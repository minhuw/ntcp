//! Formal L4 implementation-level `stateright` Replay-BFS verification over
//! `ntcp-native`'s REAL production `Network`, `SharedFlows`, `Inbox`,
//! `RetainedQueue`, and `ntcp::Endpoint` implementations.
//!
//! Every `stateright::Model` in this module is L4 (implementation-level bounded
//! model checking) driving real production code with canonical `#[cfg(test)]`
//! internal observation snapshots (zero production runtime or layout cost):
//! 1. `RealSharedFlowsRebindBfsModel`: dual-worker `Network + SharedFlows`
//!    close / immediate-rebind / stale-handle reclose lifecycle.
//! 2. `RealFlowOwnershipBfsModel`: multi-worker 4-tuple ownership, SYN redirect,
//!    pending-cookie reserve/handoff/retarget, CAP=2 full-inbox `RequeueSelf`,
//!    budget-2 direct-RX vs queued-handoff race, and `SynCookies::Overflow`
//!    held-redirect release vs stale queued `held` ACK.
//! 3. `RealRetainedQueueBfsModel`: real `Network + SharedFlows + RetainedQueue`
//!    3-owner per-connection FIFO, O(1) rotation starvation-freedom at
//!    `WorkBudget.receive = 1`, and node/buffer debt conservation.
//!    `StillLinkBfsModel`: real `Network + RetainedQueue + LinkWatch` on a link that takes nothing
//!    for a while or for good: input without a place waits, is dropped only once the link stands
//!    still, and reception always goes on.
//! 4. `RealEndpointListenerCloseBfsModel` &
//!    `RealNetworkListenerCloseSharedFlowsBfsModel`: listener close vs stateful
//!    half-open children, reserved stateless SYN-ACKs, immediate rebind with
//!    same-4-tuple reuse, immediate `SharedFlows` unlisten, and bounded SYN
//!    handoffs against a closing listener.
//!
//! Also retains deterministic real-code conformance tests (explicitly labeled as
//! deterministic conformance tests, not `stateright` proofs) at the bottom.

use crate::driver::RetainedQueueInternalSnap;
use crate::flows::SharedFlowsInternalSnap;
use crate::test_support::Stepped;
use crate::{
    ConnId, DEFAULT_FLOW_KEY, DriveReport, Error, EthernetNextHop, Event, FlowOwnership, Link,
    ListenerId, Network, NetworkConfig, NetworkInternalSnap, ReadOutcome, Result,
    SharedFlowLimits, SharedFlows, SharedNeighborLimits, SharedNeighbors, State, WorkBudget,
    WriteOptions,
};
use ntcp::{DropReason, SynCookies};
use ntcp_io::{PacketIo, PacketLayer, TxOutcome};
use stateright::{Checker, Model, Property};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex},
};

// =============================================================================
// Safe, zero-unsafe in-memory wire / packet helpers for L4 Replay-BFS
// =============================================================================

const BUDGET: WorkBudget = WorkBudget::new(32, 32, 32, 32);
const MS: u64 = 1_000;
const SECOND: u64 = 1_000_000;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 1];
const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 2];
const SYN_MSS_OPT: [u8; 4] = [2, 4, 0x05, 0xb4];

#[derive(Clone, Default)]
struct MockQueue(Arc<Mutex<VecDeque<Vec<u8>>>>);

impl MockQueue {
    fn push(&self, p: Vec<u8>) {
        self.0.lock().unwrap().push_back(p);
    }
    fn pop(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().pop_front()
    }
    fn drain(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().drain(..).collect()
    }
    fn packets(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().iter().cloned().collect()
    }
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }
    fn extend(&self, pkts: impl IntoIterator<Item = Vec<u8>>) {
        self.0.lock().unwrap().extend(pkts);
    }
}

#[derive(Default)]
struct MockWireState {
    blocked: bool,
    /// So many frames are taken all the same.
    room: usize,
    /// So many calls more report one buffer reclaimed each.
    reclaims: usize,
    blocked_port_mask: u8,
    port_map: [u16; 3],
}

#[derive(Clone, Default)]
struct MockCtrl(Arc<Mutex<MockWireState>>);

impl MockCtrl {
    fn set_blocked(&self, blocked: bool) {
        self.0.lock().unwrap().blocked = blocked;
    }
    fn set_blocked_ports(&self, mask: u8, ports: [u16; 3]) {
        let mut s = self.0.lock().unwrap();
        s.blocked_port_mask = mask;
        s.port_map = ports;
    }
}

struct MockWire {
    layer: PacketLayer,
    max_packet_len: usize,
    incoming: MockQueue,
    outgoing: MockQueue,
    ctrl: MockCtrl,
}

impl MockWire {
    fn new(layer: PacketLayer, incoming: MockQueue, outgoing: MockQueue) -> Self {
        Self {
            layer,
            max_packet_len: if layer == PacketLayer::Ethernet { 1514 } else { 1500 },
            incoming,
            outgoing,
            ctrl: MockCtrl::default(),
        }
    }
    fn ctrl(&self) -> MockCtrl {
        self.ctrl.clone()
    }
}

impl PacketIo for MockWire {
    fn layer(&self) -> PacketLayer {
        self.layer
    }
    fn max_packet_len(&self) -> Option<usize> {
        Some(self.max_packet_len)
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(pkt) = self.incoming.pop() else {
            return Ok(None);
        };
        assert!(pkt.len() <= out.len());
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        let mut s = self.ctrl.0.lock().unwrap();
        if s.blocked {
            if s.room == 0 {
                return Ok(TxOutcome::WouldBlock);
            }
            s.room -= 1;
        }
        if s.blocked_port_mask != 0 {
            let ip_off = usize::from(self.layer == PacketLayer::Ethernet) * 14;
            if packet.len() >= ip_off + 24 && (packet[ip_off] >> 4) == 4 && packet[ip_off + 9] == 6
            {
                let ihl = usize::from(packet[ip_off] & 0x0f) * 4;
                if packet.len() >= ip_off + ihl + 4 {
                    let dst_port =
                        u16::from_be_bytes([packet[ip_off + ihl + 2], packet[ip_off + ihl + 3]]);
                    for (idx, &p) in s.port_map.iter().enumerate() {
                        if dst_port == p && (s.blocked_port_mask & (1u8 << idx)) != 0 {
                            return Ok(TxOutcome::WouldBlock);
                        }
                    }
                }
            }
        }
        drop(s);
        self.outgoing.push(packet.to_vec());
        Ok(TxOutcome::Submitted)
    }
    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> {
        let mut s = self.ctrl.0.lock().unwrap();
        let reclaimed = s.reclaims.min(budget).min(1);
        s.reclaims -= reclaimed;
        Ok(reclaimed)
    }
}

struct MockStation {
    network: Network<MockWire>,
    incoming: MockQueue,
    outgoing: MockQueue,
    ctrl: MockCtrl,
    now: u64,
}

impl MockStation {
    fn build(layer: PacketLayer, make: impl FnOnce(MockWire) -> Result<Network<MockWire>>) -> Result<Self> {
        let (incoming, outgoing) = (MockQueue::default(), MockQueue::default());
        let wire = MockWire::new(layer, incoming.clone(), outgoing.clone());
        let ctrl = wire.ctrl();
        Ok(Self { network: make(wire)?, incoming, outgoing, ctrl, now: 0 })
    }
    fn drive(&mut self, now: u64) -> DriveReport {
        self.now = now;
        self.network.drive(now, BUDGET).unwrap()
    }
    #[track_caller]
    fn step(&mut self, now: u64) {
        self.now = now;
        self.network.drive_step(now, BUDGET);
    }
    fn sent(&self) -> Vec<Vec<u8>> {
        self.outgoing.drain()
    }
    fn deliver(&self, frames: &[Vec<u8>]) {
        self.incoming.extend(frames.iter().cloned());
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut h = Vec::with_capacity(20 + payload.len());
    h.extend_from_slice(&[0x45, 0]);
    h.extend_from_slice(&total.to_be_bytes());
    h.extend_from_slice(&[0, 7, 0x40, 0, 64, proto, 0, 0]);
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    let sum = checksum(&h);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

#[allow(clippy::too_many_arguments)]
fn tcp_ipv4_with_opts(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = [0u8; 256];
    let n = ntcp::wire::encode(
        ntcp::IpMetadata { source: IpAddr::V4(*src.ip()), destination: IpAddr::V4(*dst.ip()) },
        ntcp::wire::Header {
            source_port: src.port(),
            destination_port: dst.port(),
            sequence: seq,
            acknowledgment: ack,
            flags,
            ae: false,
            window: 65535,
            urgent_pointer: 0,
        },
        opts,
        payload,
        &mut seg,
    )
    .expect("encode IPv4/TCP test segment");
    ipv4(*src.ip(), *dst.ip(), 6, &seg[..n])
}

#[allow(clippy::too_many_arguments)]
fn tcp_packet(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => tcp_ipv4_with_opts(
            SocketAddrV4::new(s, sport),
            SocketAddrV4::new(d, dport),
            seq,
            ack,
            flags,
            &[],
            payload,
        ),
        _ => panic!("IPv4 test packet expected"),
    }
}

fn eth_frame(dst: [u8; 6], src: [u8; 6], et: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity((14 + payload.len()).max(60));
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&et.to_be_bytes());
    f.extend_from_slice(payload);
    if f.len() < 60 {
        f.resize(60, 0);
    }
    f
}

fn ethertype(f: &[u8]) -> u16 {
    u16::from_be_bytes([f[12], f[13]])
}

fn arp_reply(
    sender_mac: [u8; 6],
    sender_ip: Ipv4Addr,
    target_mac: [u8; 6],
    target_ip: Ipv4Addr,
) -> ntcp_arp::Arp {
    ntcp_arp::Arp {
        operation: ntcp_arp::Operation::Reply,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    }
}

fn arp_frame(dst: [u8; 6], arp: &ntcp_arp::Arp) -> Vec<u8> {
    let mut out = vec![0; 60];
    let len = ntcp_arp::encode_frame(&mut out, arp.sender_mac, dst, arp).unwrap();
    out.truncate(len);
    out
}

fn arps(frames: &[Vec<u8>]) -> Vec<([u8; 6], ntcp_arp::Arp)> {
    frames
        .iter()
        .filter_map(|f| ntcp_arp::parse_frame(f).ok())
        .map(|(d, _, a)| (d, a))
        .collect()
}

fn eth_ipv4(frames: &[Vec<u8>]) -> Vec<&Vec<u8>> {
    frames.iter().filter(|f| ethertype(f) == 0x0800).collect()
}

fn ip_header_len(ip: &[u8]) -> usize {
    if ip[0] >> 4 == 6 { 40 } else { usize::from(ip[0] & 0x0f) * 4 }
}

fn ip_total_len(ip: &[u8]) -> usize {
    if ip[0] >> 4 == 6 {
        40 + usize::from(u16::from_be_bytes([ip[4], ip[5]]))
    } else {
        usize::from(u16::from_be_bytes([ip[2], ip[3]]))
    }
}

fn tcp_slice(ip: &[u8]) -> &[u8] {
    &ip[ip_header_len(ip)..]
}

fn tcp_flags(ip: &[u8]) -> u8 {
    tcp_slice(ip)[13]
}

fn tcp_ports(ip: &[u8]) -> (u16, u16) {
    let t = tcp_slice(ip);
    (u16::from_be_bytes([t[0], t[1]]), u16::from_be_bytes([t[2], t[3]]))
}

fn parse_ipv4_tcp_header(ip: &[u8]) -> ntcp::wire::Header {
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let total = ip_total_len(ip).min(ip.len());
    let ihl = ip_header_len(ip);
    ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(src), destination: IpAddr::V4(dst) },
        &ip[ihl..total],
    )
    .expect("valid IPv4/TCP segment")
    .header
}

fn read_all<P: PacketIo>(net: &mut Network<P>, id: ConnId) -> Vec<u8> {
    let (mut res, mut buf) = (Vec::new(), [0u8; 4096]);
    loop {
        match net.try_read(id, &mut buf) {
            Ok(ReadOutcome::Data { len, .. }) => res.extend_from_slice(&buf[..len]),
            Err(e) if e.is_would_block() => return res,
            Ok(ReadOutcome::Eof) => return res,
            Err(Error::ConnectionClosed(_)) | Err(Error::InvalidHandle) => return res,
            other => panic!("read_all: {other:?}"),
        }
    }
}

fn base_config(addr: IpAddr) -> NetworkConfig {
    let mut c = NetworkConfig::new(addr, 1500);
    c.tcp.max_connections = 8;
    c.tcp.max_listeners = 2;
    c
}

fn fast_bfs_config(addr: Ipv4Addr, syn_cookies: SynCookies) -> NetworkConfig {
    let mut c = NetworkConfig::new(IpAddr::V4(addr), 576);
    c.tcp.syn_cookies = syn_cookies;
    c.tcp.max_connections = 8;
    c.tcp.max_listeners = 2;
    c.tcp.max_control_packets = 12;
    c.tcp.connection.send_capacity = 4096;
    c.tcp.connection.receive_capacity = 4096;
    c.tcp.connection.timestamps = false;
    c.tcp.connection.delayed_ack_us = 0;
    c.tcp.connection.adaptive_ack = false;
    c.tcp.connection.nagle = false;
    c.reassembly_datagrams = 0;
    c.icmp_output_messages = 0;
    c
}

fn eth_arp_config(local: Ipv4Addr, mac: [u8; 6], gateway: Option<Ipv4Addr>) -> NetworkConfig {
    let mut c = NetworkConfig::new(IpAddr::V4(local), 1500);
    c.tcp.max_connections = 4;
    c.tcp.max_listeners = 1;
    c.tcp.connection.send_capacity = 4096;
    c.tcp.connection.receive_capacity = 4096;
    c.link = Link::Ethernet {
        local_mac: mac,
        next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway },
    };
    c
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum ObsState {
    Closed,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl From<State> for ObsState {
    fn from(s: State) -> Self {
        match s {
            State::Closed => Self::Closed,
            State::SynSent => Self::SynSent,
            State::SynReceived => Self::SynReceived,
            State::Established => Self::Established,
            State::FinWait1 => Self::FinWait1,
            State::FinWait2 => Self::FinWait2,
            State::CloseWait => Self::CloseWait,
            State::Closing => Self::Closing,
            State::LastAck => Self::LastAck,
            State::TimeWait => Self::TimeWait,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum ObsCloseReason {
    Normal,
    Reset,
    TimedOut,
    Aborted,
    NetworkError,
}

impl From<ntcp::CloseReason> for ObsCloseReason {
    fn from(r: ntcp::CloseReason) -> Self {
        match r {
            ntcp::CloseReason::Normal => Self::Normal,
            ntcp::CloseReason::Reset => Self::Reset,
            ntcp::CloseReason::TimedOut => Self::TimedOut,
            ntcp::CloseReason::Aborted => Self::Aborted,
            ntcp::CloseReason::NetworkError => Self::NetworkError,
        }
    }
}

fn num_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2)
}

fn check_shared_flows_conservation(
    sf: &SharedFlowsInternalSnap,
    w0_net: &NetworkInternalSnap,
    w1_net: &NetworkInternalSnap,
) -> bool {
    for slot in &sf.slots {
        if slot.counts_held != slot.redirects.len() || slot.counts_pending != slot.pending.len() {
            return false;
        }
        for p in &slot.pending {
            let sum: u32 = p.holders.iter().map(|&(_, c)| c).sum();
            if p.total == 0 || p.total != sum {
                return false;
            }
            for (w_idx, w_slot) in sf.slots.iter().enumerate() {
                let inbox_pending_for_key = w_slot
                    .inbox
                    .iter()
                    .filter(|h| h.pending_cookie && h.key == Some(p.key))
                    .count() as u32;
                if p.member_refs(w_idx) != inbox_pending_for_key {
                    return false;
                }
            }
        }
    }
    let all_inboxes_empty = sf.slots.iter().all(|s| s.inbox.is_empty());
    if all_inboxes_empty {
        if sf.slots.iter().any(|s| !s.pending.is_empty() || s.counts_pending != 0) {
            return false;
        }
        let redirects_held_by_w1 = sf.slots[0].redirects.iter().filter(|&&(_, h)| h == 1).count();
        let redirects_held_by_w0 = sf.slots[1].redirects.iter().filter(|&&(_, h)| h == 0).count();
        if redirects_held_by_w1 != w1_net.holding_flows + w1_net.time_wait_held
            || redirects_held_by_w0 != w0_net.holding_flows + w0_net.time_wait_held
        {
            return false;
        }
    }
    true
}

// =============================================================================
// L4 BFS 1 — Real Dual-Worker `Network + SharedFlows` Close/Immediate-Rebind
// Replay-BFS (kept 100% intact!)
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum RealSharedFlowsAction {
    ListenW0,
    CloseW0,
    CloseStaleW0,
    DriveW0,
    DriveW1,
    ClientSynToW0,
    ClientSynToW1,
    RelayWireAndDrive,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct RealSharedFlowsSnapshot {
    w0_active_listener_gen: Option<u8>,
    w0_listen_ops: u8,
    w0_close_ops: u8,
    w0_free_listener_slots: u8,
    w0_maintain_pending: bool,
    w0_has_stale_handle: bool,
    w0_stale_reclosed_after_rebind: bool,
    shared_listened_port80: bool,
    w0_drove_after_action: bool,
    w0_immediate_rebind: bool,
    w0_immediate_rebind_driven: bool,
    client_target: Option<u8>,
    client_state: Option<ObsState>,
    client_reason: Option<ObsCloseReason>,
    client_saw_rst: bool,
    client_started_after_immediate_rebind_drive: bool,
    closed_after_client_syn: bool,
    server_emitted_rst: bool,
    accepted_count: u8,
    w0_acceptable: bool,
    w0_rx_wire: Vec<u8>,
    w1_rx_wire: Vec<u8>,
    cli_rx_wire: Vec<u8>,
    flows_redirected_w0: usize,
    flows_redirected_w1: usize,
    w0_counters: (u64, u64, u64, u64, u64),
    w1_counters: (u64, u64, u64, u64, u64),
}

#[derive(Clone, Debug)]
struct RealSharedFlowsReplayState {
    snapshot: RealSharedFlowsSnapshot,
    trace: Vec<RealSharedFlowsAction>,
}

impl PartialEq for RealSharedFlowsReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for RealSharedFlowsReplayState {}
impl std::hash::Hash for RealSharedFlowsReplayState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

type SharedFlowsShortestMap = Arc<
    Mutex<BTreeMap<&'static str, (Vec<RealSharedFlowsAction>, RealSharedFlowsSnapshot)>>,
>;

#[derive(Clone, Debug)]
struct RealSharedFlowsRebindBfsModel {
    allow_close_stale_w0: bool,
    port_rss_w0: u16,
    port_rss_w1: u16,
    probe_port_w1: u16,
    shortest: SharedFlowsShortestMap,
}

impl RealSharedFlowsRebindBfsModel {
    const SRV_IP: Ipv4Addr = Ipv4Addr::new(10, 92, 0, 1);
    const CLI_IP: Ipv4Addr = Ipv4Addr::new(10, 92, 0, 2);
    const PROBE_IP: Ipv4Addr = Ipv4Addr::new(10, 92, 0, 99);
    const LISTEN_PORT: u16 = 80;

    fn make_flows() -> SharedFlows {
        let limits = SharedFlowLimits {
            members: 2,
            inbox_packets: 16,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..SharedFlowLimits::default()
        };
        SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..128).map(|i| i % 2).collect(),
            },
            limits,
        )
        .unwrap()
    }

    fn new(allow_close_stale_w0: bool) -> Self {
        let flows = Self::make_flows();
        let make_cfg = || {
            let mut cfg = base_config(IpAddr::V4(Self::SRV_IP));
            cfg.tcp.max_listeners = 2;
            cfg
        };
        let _w0 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_cfg(), w, [51; 32], 0, None, &flows, 0)
        })
        .unwrap();
        let _w1 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_cfg(), w, [52; 32], 0, None, &flows, 1)
        })
        .unwrap();
        let local = SocketAddrV4::new(Self::SRV_IP, Self::LISTEN_PORT);
        let port_rss_w0 = (40_000..=50_000)
            .find(|&p| flows.owner(local, SocketAddrV4::new(Self::CLI_IP, p)) == Some(0))
            .expect("client port hashed to worker 0");
        let port_rss_w1 = (40_000..=50_000)
            .find(|&p| flows.owner(local, SocketAddrV4::new(Self::CLI_IP, p)) == Some(1))
            .expect("client port hashed to worker 1");
        let probe_port_w1 = (40_000..=50_000)
            .find(|&p| flows.owner(local, SocketAddrV4::new(Self::PROBE_IP, p)) == Some(1))
            .expect("probe port hashed to worker 1");
        Self {
            allow_close_stale_w0,
            port_rss_w0,
            port_rss_w1,
            probe_port_w1,
            shortest: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn record_shortest(&self, name: &'static str, state: &RealSharedFlowsReplayState) {
        let mut map = self.shortest.lock().unwrap();
        let replace = map
            .get(name)
            .is_none_or(|(best, _)| state.trace.len() < best.len());
        if replace {
            map.insert(name, (state.trace.clone(), state.snapshot.clone()));
        }
    }

    fn replay(&self, trace: &[RealSharedFlowsAction]) -> RealSharedFlowsSnapshot {
        let flows = Self::make_flows();
        let make_worker_cfg = |ephemeral: std::ops::RangeInclusive<u16>| {
            let mut cfg = base_config(IpAddr::V4(Self::SRV_IP));
            cfg.tcp.syn_cookies = SynCookies::Overflow;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.max_connections = 8;
            cfg.tcp.connection.timestamps = false;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.ephemeral_ports = ephemeral;
            cfg
        };
        let mut w0 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_worker_cfg(32768..=60999), w, [51; 32], 0, None, &flows, 0)
        })
        .unwrap();
        let mut w1 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                make_worker_cfg(Self::LISTEN_PORT..=Self::LISTEN_PORT),
                w,
                [52; 32],
                0,
                None,
                &flows,
                1,
            )
        })
        .unwrap();
        let mut cli_cfg = base_config(IpAddr::V4(Self::CLI_IP));
        cli_cfg.tcp.max_connections = 4;
        cli_cfg.tcp.connection.timestamps = false;
        cli_cfg.tcp.connection.delayed_ack_us = 0;
        cli_cfg.tcp.connection.adaptive_ack = false;
        let mut cli = MockStation::build(PacketLayer::Ip, |w| {
            Network::new(cli_cfg, w, [53; 32], 0)
        })
        .unwrap();

        let mut now = 1_000u64;
        let mut active_listener: Option<(ListenerId, u8)> = None;
        let mut stale_closed_listener: Option<ListenerId> = None;
        let mut w0_listen_ops = 0u8;
        let mut w0_close_ops = 0u8;
        let mut maintain_pending_tracker = false;
        let mut w0_stale_reclosed_after_rebind = false;
        let mut w0_drove_after_action = false;
        let mut w0_immediate_rebind = false;
        let mut w0_immediate_rebind_driven = false;
        let mut client: Option<(ConnId, u8)> = None;
        let mut client_started_after_immediate_rebind_drive = false;
        let mut closed_after_client_syn = false;
        let mut server_emitted_rst = false;
        let mut accepted_count = 0u8;

        let forward_server_tx = |frames: Vec<Vec<u8>>, cli_in: &MockQueue, saw_rst: &mut bool| {
            for f in frames {
                if tcp_flags(&f) & RST != 0 {
                    *saw_rst = true;
                }
                cli_in.push(f);
            }
        };

        let route_cli_tx = |frames: Vec<Vec<u8>>, w0_in: &MockQueue, w1_in: &MockQueue| {
            for f in frames {
                let (sp, dp) = tcp_ports(&f);
                let owner = flows
                    .owner(
                        SocketAddrV4::new(Self::SRV_IP, dp),
                        SocketAddrV4::new(Self::CLI_IP, sp),
                    )
                    .expect("IPv4 flow owner");
                if owner == 0 {
                    w0_in.push(f);
                } else {
                    w1_in.push(f);
                }
            }
        };

        for &act in trace {
            match act {
                RealSharedFlowsAction::ListenW0 => {
                    let lid = w0.network.listen(Self::LISTEN_PORT, 4).unwrap();
                    w0_listen_ops += 1;
                    active_listener = Some((lid, w0_listen_ops));
                    if maintain_pending_tracker {
                        w0_immediate_rebind = true;
                    }
                    w0_drove_after_action = false;
                }
                RealSharedFlowsAction::CloseW0 => {
                    let (lid, _) = active_listener.take().unwrap();
                    w0.network.close_listener(lid).unwrap();
                    stale_closed_listener = Some(lid);
                    w0_close_ops += 1;
                    maintain_pending_tracker = true;
                    if client.is_some() {
                        closed_after_client_syn = true;
                    }
                    w0_drove_after_action = false;
                }
                RealSharedFlowsAction::CloseStaleW0 => {
                    if let Some(old_lid) = stale_closed_listener {
                        let _ = w0.network.close_listener(old_lid);
                        if active_listener.is_some() {
                            w0_stale_reclosed_after_rebind = true;
                        }
                    }
                    w0_drove_after_action = false;
                }
                RealSharedFlowsAction::DriveW0 => {
                    now += MS;
                    w0.network.drive_step(now, BUDGET);
                    forward_server_tx(w0.sent(), &cli.incoming, &mut server_emitted_rst);
                    if let Some((lid, _)) = active_listener {
                        while w0.network.accept(lid).is_ok() {
                            accepted_count += 1;
                        }
                    }
                    maintain_pending_tracker = false;
                    stale_closed_listener = None;
                    w0_drove_after_action = true;
                    if w0_immediate_rebind && active_listener.is_some() {
                        w0_immediate_rebind_driven = true;
                    }
                }
                RealSharedFlowsAction::DriveW1 => {
                    now += MS;
                    w1.network.drive_step(now, BUDGET);
                    forward_server_tx(w1.sent(), &cli.incoming, &mut server_emitted_rst);
                }
                RealSharedFlowsAction::ClientSynToW0 => {
                    let cid = cli
                        .network
                        .connect_from(
                            SocketAddr::new(IpAddr::V4(Self::SRV_IP), Self::LISTEN_PORT),
                            Some(self.port_rss_w0),
                        )
                        .unwrap();
                    now += MS;
                    cli.network.drive_step(now, BUDGET);
                    for f in cli.sent() {
                        w0.incoming.push(f);
                    }
                    client = Some((cid, 0));
                }
                RealSharedFlowsAction::ClientSynToW1 => {
                    let cid = cli
                        .network
                        .connect_from(
                            SocketAddr::new(IpAddr::V4(Self::SRV_IP), Self::LISTEN_PORT),
                            Some(self.port_rss_w1),
                        )
                        .unwrap();
                    now += MS;
                    cli.network.drive_step(now, BUDGET);
                    for f in cli.sent() {
                        w1.incoming.push(f);
                    }
                    client = Some((cid, 1));
                    if w0_immediate_rebind_driven && active_listener.is_some() {
                        client_started_after_immediate_rebind_drive = true;
                    }
                }
                RealSharedFlowsAction::RelayWireAndDrive => {
                    now += MS;
                    cli.network.drive_step(now, BUDGET);
                    route_cli_tx(cli.sent(), &w0.incoming, &w1.incoming);
                    now += MS;
                    w1.network.drive_step(now, BUDGET);
                    forward_server_tx(w1.sent(), &cli.incoming, &mut server_emitted_rst);
                    now += MS;
                    w0.network.drive_step(now, BUDGET);
                    forward_server_tx(w0.sent(), &cli.incoming, &mut server_emitted_rst);
                    if let Some((lid, _)) = active_listener {
                        while w0.network.accept(lid).is_ok() {
                            accepted_count += 1;
                        }
                    }
                    maintain_pending_tracker = false;
                    stale_closed_listener = None;
                    w0_drove_after_action = true;
                    if w0_immediate_rebind && active_listener.is_some() {
                        w0_immediate_rebind_driven = true;
                    }
                }
            }
        }

        let (client_state, client_reason) = match client {
            Some((cid, _)) => {
                let info = cli.network.connection_info(cid).unwrap();
                (Some(ObsState::from(info.state)), info.reason.map(ObsCloseReason::from))
            }
            None => (None, None),
        };
        let client_saw_rst = client_reason == Some(ObsCloseReason::Reset);
        let w0_acceptable = active_listener
            .map(|(lid, _)| w0.network.acceptable(lid).unwrap_or(false))
            .unwrap_or(false);
        let w0_rx_wire: Vec<u8> = w0.incoming.packets().iter().map(|p| tcp_flags(p)).collect();
        let w1_rx_wire: Vec<u8> = w1.incoming.packets().iter().map(|p| tcp_flags(p)).collect();
        let cli_rx_wire: Vec<u8> = cli.incoming.packets().iter().map(|p| tcp_flags(p)).collect();
        let c0 = w0.network.stack_counters();
        let c1 = w1.network.stack_counters();
        let flows_redirected_w0 = flows.redirected(0);
        let flows_redirected_w1 = flows.redirected(1);

        let probe_peer = SocketAddr::new(IpAddr::V4(Self::PROBE_IP), self.probe_port_w1);
        let shared_listened_port80 = match w1.network.connect(probe_peer) {
            Err(Error::AddressNotAvailable) => true,
            Ok(_) => false,
            Err(other) => panic!("unexpected SharedFlows listener probe error: {other:?}"),
        };
        let mut w0_free_listener_slots = 0u8;
        for probe_port in [81u16, 82u16] {
            match w0.network.listen(probe_port, 1) {
                Ok(_) => w0_free_listener_slots += 1,
                Err(Error::Capacity) => break,
                Err(other) => panic!("unexpected w0 free listener probe error: {other:?}"),
            }
        }
        let w0_maintain_pending =
            (u8::from(active_listener.is_some()) + w0_free_listener_slots) < 2;
        assert_eq!(
            w0_maintain_pending, maintain_pending_tracker,
            "probed worker 0 maintain-pending flag must match real listener slot occupancy"
        );

        RealSharedFlowsSnapshot {
            w0_active_listener_gen: active_listener.map(|(_, g)| g),
            w0_listen_ops,
            w0_close_ops,
            w0_free_listener_slots,
            w0_maintain_pending,
            w0_has_stale_handle: stale_closed_listener.is_some(),
            w0_stale_reclosed_after_rebind,
            shared_listened_port80,
            w0_drove_after_action,
            w0_immediate_rebind,
            w0_immediate_rebind_driven,
            client_target: client.map(|(_, t)| t),
            client_state,
            client_reason,
            client_saw_rst,
            client_started_after_immediate_rebind_drive,
            closed_after_client_syn,
            server_emitted_rst,
            accepted_count,
            w0_acceptable,
            w0_rx_wire,
            w1_rx_wire,
            cli_rx_wire,
            flows_redirected_w0,
            flows_redirected_w1,
            w0_counters: (
                c0.received,
                c0.transmitted,
                c0.handed_off,
                c0.handoffs_received,
                c0.redirected,
            ),
            w1_counters: (
                c1.received,
                c1.transmitted,
                c1.handed_off,
                c1.handoffs_received,
                c1.redirected,
            ),
        }
    }
}

impl Model for RealSharedFlowsRebindBfsModel {
    type State = RealSharedFlowsReplayState;
    type Action = RealSharedFlowsAction;

    fn init_states(&self) -> Vec<Self::State> {
        let trace = Vec::new();
        let snapshot = self.replay(&trace);
        vec![RealSharedFlowsReplayState { snapshot, trace }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        if s.w0_active_listener_gen.is_none()
            && s.w0_listen_ops < 2
            && s.w0_free_listener_slots > 0
        {
            actions.push(RealSharedFlowsAction::ListenW0);
        }
        if s.w0_active_listener_gen.is_some() {
            actions.push(RealSharedFlowsAction::CloseW0);
        }
        if self.allow_close_stale_w0
            && s.w0_has_stale_handle
            && !s.w0_stale_reclosed_after_rebind
        {
            actions.push(RealSharedFlowsAction::CloseStaleW0);
        }
        let pending_handoffs = (s.w0_counters.2 + s.w1_counters.2 + s.w0_counters.4 + s.w1_counters.4)
            > (s.w0_counters.3 + s.w1_counters.3);
        if s.w0_maintain_pending
            || !s.w0_rx_wire.is_empty()
            || pending_handoffs
            || s.w0_acceptable
            || !s.w0_drove_after_action
        {
            actions.push(RealSharedFlowsAction::DriveW0);
        }
        if !s.w1_rx_wire.is_empty() || pending_handoffs {
            actions.push(RealSharedFlowsAction::DriveW1);
        }
        if s.client_target.is_none() {
            actions.push(RealSharedFlowsAction::ClientSynToW0);
            actions.push(RealSharedFlowsAction::ClientSynToW1);
        }
        if s.client_target.is_some()
            && (!s.cli_rx_wire.is_empty()
                || !s.w0_rx_wire.is_empty()
                || !s.w1_rx_wire.is_empty()
                || pending_handoffs
                || s.w0_acceptable
                || s.w0_maintain_pending)
        {
            actions.push(RealSharedFlowsAction::RelayWireAndDrive);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = self.replay(&trace);
        Some(RealSharedFlowsReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::always("shared_registry_matches_local_listener", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let ok = !(snap.w0_drove_after_action
                    && snap.w0_active_listener_gen.is_some()
                    && !snap.shared_listened_port80);
                if !ok {
                    m.record_shortest("shared_registry_matches_local_listener", s);
                }
                ok
            }),
            Property::always(
                "immediate_rebind_accepts_cross_worker_client",
                |m: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    let ok = if snap.client_started_after_immediate_rebind_drive
                        && snap.w0_active_listener_gen.is_some()
                        && !snap.closed_after_client_syn
                    {
                        !snap.client_saw_rst
                    } else {
                        true
                    };
                    if !ok {
                        m.record_shortest("immediate_rebind_accepts_cross_worker_client", s);
                    }
                    ok
                },
            ),
            Property::always(
                "active_listener_always_registered_in_shared_flows",
                |m: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    let ok = snap.w0_active_listener_gen.is_none() || snap.shared_listened_port80;
                    if !ok {
                        m.record_shortest("active_listener_always_registered_in_shared_flows", s);
                    }
                    ok
                },
            ),
            Property::sometimes("reached_close_immediate_rebind_drive", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let hit = snap.w0_immediate_rebind_driven && snap.w0_active_listener_gen.is_some();
                if hit {
                    m.record_shortest("reached_close_immediate_rebind_drive", s);
                }
                hit
            }),
            Property::sometimes("reached_cross_worker_syn_accepted", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let hit = snap.client_target == Some(1)
                    && snap.accepted_count == 1
                    && snap.client_state == Some(ObsState::Established);
                if hit {
                    m.record_shortest("reached_cross_worker_syn_accepted", s);
                }
                hit
            }),
            Property::sometimes(
                "reached_close_immediate_rebind_drive_cross_worker_accepted",
                |m: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    let hit = snap.client_started_after_immediate_rebind_drive
                        && snap.accepted_count == 1
                        && snap.client_state == Some(ObsState::Established);
                    if hit {
                        m.record_shortest(
                            "reached_close_immediate_rebind_drive_cross_worker_accepted",
                            s,
                        );
                    }
                    hit
                },
            ),
        ];
        if self.allow_close_stale_w0 {
            props.push(Property::always(
                "stale_reclose_before_drive_preserves_shared_registry",
                |m: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    let ok = !(snap.w0_stale_reclosed_after_rebind
                        && !snap.w0_drove_after_action
                        && snap.w0_active_listener_gen.is_some()
                        && !snap.shared_listened_port80);
                    if !ok {
                        m.record_shortest(
                            "stale_reclose_before_drive_preserves_shared_registry",
                            s,
                        );
                    }
                    ok
                },
            ));
            props.push(Property::sometimes(
                "reached_stale_reclose_after_rebind",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.w0_stale_reclosed_after_rebind;
                    if hit {
                        m.record_shortest("reached_stale_reclose_after_rebind", s);
                    }
                    hit
                },
            ));
        }
        props
    }
}

#[test]
fn l4_real_shared_flows_rebind_bfs() {
    let model = RealSharedFlowsRebindBfsModel::new(false);
    let shortest = model.shortest.clone();
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS 1: RealSharedFlowsRebindBfsModel] explored {unique_states} unique canonical states"
    );

    let best = shortest.lock().unwrap();
    let mut failures = Vec::new();
    for name in [
        "shared_registry_matches_local_listener",
        "immediate_rebind_accepts_cross_worker_client",
        "active_listener_always_registered_in_shared_flows",
    ] {
        if let Some(path) = checker.discovery(name) {
            let (actions, snap) = best
                .get(name)
                .cloned()
                .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
            failures.push(format!(
                "VIOLATED always `{name}` (min_len={}): actions={actions:?}\n  final_snapshot={snap:?}",
                actions.len(),
            ));
        }
    }
    for name in [
        "reached_close_immediate_rebind_drive",
        "reached_cross_worker_syn_accepted",
        "reached_close_immediate_rebind_drive_cross_worker_accepted",
    ] {
        match checker.discovery(name) {
            Some(path) => {
                let actions = best
                    .get(name)
                    .map(|(t, _)| t.clone())
                    .unwrap_or_else(|| path.into_actions());
                eprintln!(
                    "  sometimes `{name}` REACHED (min_len={}): {actions:?}",
                    actions.len(),
                );
            }
            None => {
                failures.push(format!(
                    "UNREACHED sometimes `{name}` across {unique_states} unique states"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "L4 BFS 1 (`RealSharedFlowsRebindBfsModel`, {unique_states} unique states) found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn l4_real_shared_flows_stale_listener_reclose_bfs() {
    let model = RealSharedFlowsRebindBfsModel::new(true);
    let shortest = model.shortest.clone();
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS 1b: RealSharedFlowsRebindBfsModel + CloseStaleW0] explored {unique_states} unique canonical states"
    );

    let best = shortest.lock().unwrap();
    let mut failures = Vec::new();
    for name in [
        "stale_reclose_before_drive_preserves_shared_registry",
        "active_listener_always_registered_in_shared_flows",
        "shared_registry_matches_local_listener",
        "immediate_rebind_accepts_cross_worker_client",
    ] {
        if let Some(path) = checker.discovery(name) {
            let (actions, snap) = best
                .get(name)
                .cloned()
                .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
            failures.push(format!(
                "VIOLATED always `{name}` (min_len={}): actions={actions:?}\n  final_snapshot={snap:?}",
                actions.len(),
            ));
        }
    }
    for name in [
        "reached_stale_reclose_after_rebind",
        "reached_close_immediate_rebind_drive",
        "reached_cross_worker_syn_accepted",
        "reached_close_immediate_rebind_drive_cross_worker_accepted",
    ] {
        match checker.discovery(name) {
            Some(path) => {
                let actions = best
                    .get(name)
                    .map(|(t, _)| t.clone())
                    .unwrap_or_else(|| path.into_actions());
                eprintln!(
                    "  sometimes `{name}` REACHED (min_len={}): {actions:?}",
                    actions.len(),
                );
            }
            None => {
                failures.push(format!(
                    "UNREACHED sometimes `{name}` across {unique_states} unique states"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "L4 BFS 1b (`CloseStaleW0`, {unique_states} unique states) found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// =============================================================================
// L4 BFS 2 — Real Multi-Worker `Network + SharedFlows + Endpoint` Flow
// Ownership, Pending-Cookie Retarget, CAP=2 Full-Inbox RequeueSelf, Budget-2
// Direct-RX Race, and Overflow-SYN Release (replaces legacy FlowOwnershipModel)
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FlowOwnershipScenario {
    Cap2RequeuePingPong,
    DirectRxBudget2Migration,
    OverflowSynRelease,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum FlowOwnershipAction {
    OpenW0,
    CloseW1,
    ReopenW1,
    CloseW0,
    SendCookieAckToW0(usize),
    SendDataToW0(usize),
    SendDataToW1Direct(usize),
    SendRstToW0(usize),
    QueueOverflowBatchAtW0,
    SendOverflowStartToW0,
    DriveW0 { rx_budget: usize },
    DriveW1 { rx_budget: usize },
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct FlowOwnershipSnapshot {
    shared_flows: SharedFlowsInternalSnap,
    w0_net: NetworkInternalSnap,
    w1_net: NetworkInternalSnap,
    /// Monotone listener lifecycle phase:
    /// 0 = W1 open; 1 = W0+W1 open; 2 = W0 open; 3 = W0+W1(reopened); 4 = W1(reopened).
    listener_phase: u8,
    w0_rx_wire: Vec<(u16, u8, u32, u16)>,
    w1_rx_wire: Vec<(u16, u8, u32, u16)>,
    /// Per-flow endpoint state on (W0, W1).
    ep_states: Vec<(Option<ObsState>, Option<ObsState>)>,
    /// Per-flow accepted count and owning worker (if accepted).
    accepted_counts: Vec<u8>,
    accepted_worker: Vec<Option<u8>>,
    /// Per-flow total bytes delivered across whichever worker accepted it.
    delivered_bytes: Vec<Vec<u8>>,
    cookie_ack_sent: Vec<bool>,
    data_sent: Vec<bool>,
    rst_sent: Vec<bool>,
    overflow_batch_queued: bool,
    overflow_start_sent: bool,
    w0_needs_close_reclaim: bool,
    w1_needs_close_reclaim: bool,
    server_rst_count: u64,
    cpu_backlog_drops: u64,
    no_socket_drops: u64,
    redirect_full_drops: u64,
    handoffs_dropped: u64,
    // Non-vacuity regime witnesses:
    saw_cap2_full_inbox_requeue_self: bool,
    saw_direct_rx_while_pending_in_inbox_budget2: bool,
    saw_overflow_syn_released_redirect_with_stale_held_ack: bool,
    saw_w0_accepted_then_w1_drained_stale_held_ack: bool,
}

#[derive(Clone, Debug)]
struct FlowOwnershipReplayState {
    snapshot: FlowOwnershipSnapshot,
    trace: Vec<FlowOwnershipAction>,
}

impl PartialEq for FlowOwnershipReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for FlowOwnershipReplayState {}
impl std::hash::Hash for FlowOwnershipReplayState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

#[derive(Clone, Debug)]
struct RealFlowOwnershipBfsModel {
    scenario: FlowOwnershipScenario,
    flow_count: usize,
    inbox_packets: usize,
    client_ports: Vec<u16>,
    filler_ports: [u16; 3],
}

impl RealFlowOwnershipBfsModel {
    const SRV_IP: Ipv4Addr = Ipv4Addr::new(10, 93, 0, 10);
    const CLI_IP: Ipv4Addr = Ipv4Addr::new(10, 93, 0, 99);
    const LISTEN_PORT: u16 = 8080;
    const BASE_ISNS: [u32; 2] = [600_000, 700_000];

    fn make_flows(inbox_packets: usize) -> SharedFlows {
        SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..16).map(|i| i % 2).collect(),
            },
            SharedFlowLimits {
                members: 2,
                inbox_packets,
                packet_bytes: 576,
                redirected_flows: 4,
                memory_batch_bytes: 0,
                ..SharedFlowLimits::default()
            },
        )
        .unwrap()
    }

    fn new(scenario: FlowOwnershipScenario) -> Self {
        let (flow_count, inbox_packets) = match scenario {
            FlowOwnershipScenario::Cap2RequeuePingPong => (1, 2),
            FlowOwnershipScenario::DirectRxBudget2Migration => (2, 4),
            FlowOwnershipScenario::OverflowSynRelease => (1, 8),
        };
        let flows = Self::make_flows(inbox_packets);
        let syn_mode = match scenario {
            FlowOwnershipScenario::OverflowSynRelease => SynCookies::Overflow,
            _ => SynCookies::Always,
        };
        let _w0 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                fast_bfs_config(Self::SRV_IP, syn_mode),
                w,
                [61; 32],
                0,
                None,
                &flows,
                0,
            )
        })
        .unwrap();
        let _w1 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                fast_bfs_config(Self::SRV_IP, syn_mode),
                w,
                [62; 32],
                0,
                None,
                &flows,
                1,
            )
        })
        .unwrap();
        let dst = SocketAddrV4::new(Self::SRV_IP, Self::LISTEN_PORT);
        let client_ports: Vec<u16> = (61_000..)
            .filter(|&p| flows.owner(dst, SocketAddrV4::new(Self::CLI_IP, p)) == Some(0))
            .take(flow_count)
            .collect();
        let fillers: Vec<u16> = (62_000..)
            .filter(|&p| flows.owner(dst, SocketAddrV4::new(Self::CLI_IP, p)) == Some(1))
            .take(3)
            .collect();
        Self {
            scenario,
            flow_count,
            inbox_packets,
            client_ports,
            filler_ports: [fillers[0], fillers[1], fillers[2]],
        }
    }

    fn expected_leg3_payload(&self, f: usize) -> &'static [u8] {
        match (self.scenario, f) {
            (FlowOwnershipScenario::OverflowSynRelease, _) => b"start",
            (_, 0) => b"f0-a|",
            (_, _) => b"f1-a|",
        }
    }

    fn expected_data_payload(&self, f: usize) -> &'static [u8] {
        match (self.scenario, f) {
            (FlowOwnershipScenario::OverflowSynRelease, _) => b"-more",
            (_, 0) => b"f0-b!",
            (_, _) => b"f1-b!",
        }
    }

    fn expected_full_payload(&self, f: usize, has_leg3: bool, has_data: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if has_leg3 {
            out.extend_from_slice(self.expected_leg3_payload(f));
        }
        if has_data {
            out.extend_from_slice(self.expected_data_payload(f));
        }
        out
    }

    fn wire_summary(q: &MockQueue) -> Vec<(u16, u8, u32, u16)> {
        q.packets()
            .into_iter()
            .map(|p| {
                let h = parse_ipv4_tcp_header(&p);
                let total = ip_total_len(&p).min(p.len());
                let ihl = ip_header_len(&p);
                let tcp_hdr_len = usize::from(p[ihl + 12] >> 4) * 4;
                let pay = total.saturating_sub(ihl + tcp_hdr_len) as u16;
                (h.source_port, h.flags, h.sequence, pay)
            })
            .collect()
    }

    fn replay(&self, trace: &[FlowOwnershipAction]) -> FlowOwnershipSnapshot {
        let flows = Self::make_flows(self.inbox_packets);
        let syn_mode = match self.scenario {
            FlowOwnershipScenario::OverflowSynRelease => SynCookies::Overflow,
            _ => SynCookies::Always,
        };
        let mut w0 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                fast_bfs_config(Self::SRV_IP, syn_mode),
                w,
                [61; 32],
                0,
                None,
                &flows,
                0,
            )
        })
        .unwrap();
        let mut w1 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                fast_bfs_config(Self::SRV_IP, syn_mode),
                w,
                [62; 32],
                0,
                None,
                &flows,
                1,
            )
        })
        .unwrap();

        let dst = SocketAddrV4::new(Self::SRV_IP, Self::LISTEN_PORT);
        let mut now = MS;
        let mut l0: Option<ListenerId> = None;
        let backlog = if self.scenario == FlowOwnershipScenario::OverflowSynRelease { 1 } else { 4 };
        let mut l1: Option<ListenerId> = Some(w1.network.listen(Self::LISTEN_PORT, backlog).unwrap());

        // Real-production prelude: mint genuine HMAC SYN cookies via real W0 -> W1 wire SYN!
        let mut cookie_acks = vec![0u32; self.flow_count];
        if self.scenario == FlowOwnershipScenario::OverflowSynRelease {
            // Fill W1's SYN queue (2/2) with filler 0 & 1 -> enters Overflow stateless mode.
            let mut f0_iss = 0u32;
            for (i, &fp) in self.filler_ports[..2].iter().enumerate() {
                let syn = tcp_ipv4_with_opts(
                    SocketAddrV4::new(Self::CLI_IP, fp),
                    dst,
                    110_000 + (i as u32) * 1_000,
                    0,
                    SYN,
                    &SYN_MSS_OPT,
                    &[],
                );
                w1.incoming.push(syn);
                now += MS;
                w1.step(now);
                let sa = w1.sent().into_iter().next().expect("filler SYN-ACK");
                if i == 0 {
                    f0_iss = parse_ipv4_tcp_header(&sa).sequence;
                }
            }
            // Client initial SYN -> W0 statelessly redirects to W1 -> W1 emits cookie SYN-ACK.
            let csrc = SocketAddrV4::new(Self::CLI_IP, self.client_ports[0]);
            w0.incoming.push(tcp_ipv4_with_opts(
                csrc,
                dst,
                Self::BASE_ISNS[0],
                0,
                SYN,
                &SYN_MSS_OPT,
                &[],
            ));
            now += MS;
            w0.step(now);
            now += MS;
            w1.step(now);
            let sa = w1.sent().into_iter().next().expect("overflow cookie SYN-ACK");
            cookie_acks[0] = parse_ipv4_tcp_header(&sa).sequence.wrapping_add(1);
            // RST filler 0 so W1's SYN queue drops to 1/2 (clears LISTENER_STATELESS_SYN).
            w1.incoming.push(tcp_ipv4_with_opts(
                SocketAddrV4::new(Self::CLI_IP, self.filler_ports[0]),
                dst,
                110_001,
                f0_iss.wrapping_add(1),
                RST | ACK,
                &[],
                &[],
            ));
            now += MS;
            w1.step(now);
            let _ = w1.sent();
            let _ = w0.sent();
        } else {
            for f in 0..self.flow_count {
                let csrc = SocketAddrV4::new(Self::CLI_IP, self.client_ports[f]);
                w0.incoming.push(tcp_ipv4_with_opts(
                    csrc,
                    dst,
                    Self::BASE_ISNS[f],
                    0,
                    SYN,
                    &SYN_MSS_OPT,
                    &[],
                ));
                now += MS;
                w0.step(now);
                now += MS;
                w1.step(now);
                let sa = w1.sent().into_iter().next().expect("always cookie SYN-ACK");
                cookie_acks[f] = parse_ipv4_tcp_header(&sa).sequence.wrapping_add(1);
            }
            let _ = w0.sent();
        }

        let mut listener_phase = 0u8;
        let mut accepted_counts = vec![0u8; self.flow_count];
        let mut accepted_worker = vec![None::<u8>; self.flow_count];
        let mut accepted_conns: Vec<Option<(u8, ConnId)>> = vec![None; self.flow_count];
        let mut delivered_bytes = vec![Vec::<u8>::new(); self.flow_count];
        let mut cookie_ack_sent = vec![false; self.flow_count];
        let mut data_sent = vec![false; self.flow_count];
        let mut rst_sent = vec![false; self.flow_count];
        let mut overflow_batch_queued = false;
        let mut overflow_start_sent = false;
        let mut w0_needs_close_reclaim = false;
        let mut w1_needs_close_reclaim = false;
        let mut server_rst_count = 0u64;
        let mut saw_cap2_full_inbox_requeue_self = false;
        let mut saw_direct_rx_while_pending_in_inbox_budget2 = false;
        let mut saw_overflow_syn_released_redirect_with_stale_held_ack = false;
        let mut saw_w0_accepted_then_w1_drained_stale_held_ack = false;

        let count_rsts = |frames: Vec<Vec<u8>>, rsts: &mut u64| {
            for f in frames {
                if (tcp_flags(&f) & RST) != 0 {
                    *rsts += 1;
                }
            }
        };

        let harvest_worker = |worker_idx: u8,
                              st: &mut MockStation,
                              lid: Option<ListenerId>,
                              client_ports: &[u16],
                              accepted_counts: &mut [u8],
                              accepted_worker: &mut [Option<u8>],
                              accepted_conns: &mut [Option<(u8, ConnId)>],
                              delivered_bytes: &mut [Vec<u8>],
                              needs_close_reclaim: &mut bool| {
            let mut ev = [Event::NetworkStopped; 16];
            while st.network.drain_events(&mut ev).more {}
            if let Some(l) = lid {
                while let Ok(cid) = st.network.accept(l) {
                    let peer_port = st.network.connection_info(cid).unwrap().peer.port();
                    if let Some(f) = client_ports.iter().position(|&p| p == peer_port) {
                        accepted_counts[f] += 1;
                        accepted_worker[f] = Some(worker_idx);
                        accepted_conns[f] = Some((worker_idx, cid));
                    }
                }
            }
            for f in 0..client_ports.len() {
                if let Some((w, cid)) = accepted_conns[f]
                    && w == worker_idx
                {
                    let chunk = read_all(&mut st.network, cid);
                    if !chunk.is_empty() {
                        delivered_bytes[f].extend_from_slice(&chunk);
                    }
                    if let Ok(info) = st.network.connection_info(cid)
                        && info.state == State::Closed
                    {
                        let _ = st.network.close(cid);
                        accepted_conns[f] = None;
                        *needs_close_reclaim = true;
                    }
                }
            }
            while st.network.drain_events(&mut ev).more {}
        };

        for &act in trace {
            match act {
                FlowOwnershipAction::OpenW0 => {
                    l0 = Some(w0.network.listen(Self::LISTEN_PORT, 4).unwrap());
                    listener_phase = 1;
                }
                FlowOwnershipAction::CloseW1 => {
                    w1.network.close_listener(l1.take().unwrap()).unwrap();
                    listener_phase = 2;
                }
                FlowOwnershipAction::ReopenW1 => {
                    l1 = Some(w1.network.listen(Self::LISTEN_PORT, 4).unwrap());
                    listener_phase = 3;
                }
                FlowOwnershipAction::CloseW0 => {
                    w0.network.close_listener(l0.take().unwrap()).unwrap();
                    listener_phase = 4;
                }
                FlowOwnershipAction::SendCookieAckToW0(f) => {
                    cookie_ack_sent[f] = true;
                    let csrc = SocketAddrV4::new(Self::CLI_IP, self.client_ports[f]);
                    w0.incoming.push(tcp_ipv4_with_opts(
                        csrc,
                        dst,
                        Self::BASE_ISNS[f].wrapping_add(1),
                        cookie_acks[f],
                        ACK | PSH,
                        &[],
                        self.expected_leg3_payload(f),
                    ));
                }
                FlowOwnershipAction::SendDataToW0(f) => {
                    data_sent[f] = true;
                    let csrc = SocketAddrV4::new(Self::CLI_IP, self.client_ports[f]);
                    let offset = self.expected_leg3_payload(f).len() as u32;
                    w0.incoming.push(tcp_ipv4_with_opts(
                        csrc,
                        dst,
                        Self::BASE_ISNS[f].wrapping_add(1 + offset),
                        cookie_acks[f],
                        ACK | PSH,
                        &[],
                        self.expected_data_payload(f),
                    ));
                }
                FlowOwnershipAction::SendDataToW1Direct(f) => {
                    data_sent[f] = true;
                    let csrc = SocketAddrV4::new(Self::CLI_IP, self.client_ports[f]);
                    let offset = self.expected_leg3_payload(f).len() as u32;
                    w1.incoming.push(tcp_ipv4_with_opts(
                        csrc,
                        dst,
                        Self::BASE_ISNS[f].wrapping_add(1 + offset),
                        cookie_acks[f],
                        ACK | PSH,
                        &[],
                        self.expected_data_payload(f),
                    ));
                }
                FlowOwnershipAction::SendRstToW0(f) => {
                    rst_sent[f] = true;
                    let csrc = SocketAddrV4::new(Self::CLI_IP, self.client_ports[f]);
                    let seq = Self::BASE_ISNS[f]
                        .wrapping_add(1)
                        .wrapping_add(delivered_bytes[f].len() as u32);
                    w0.incoming.push(tcp_ipv4_with_opts(
                        csrc,
                        dst,
                        seq,
                        cookie_acks[f],
                        RST | ACK,
                        &[],
                        &[],
                    ));
                }
                FlowOwnershipAction::QueueOverflowBatchAtW0 => {
                    overflow_batch_queued = true;
                    cookie_ack_sent[0] = true;
                    let csrc = SocketAddrV4::new(Self::CLI_IP, self.client_ports[0]);
                    w0.incoming.push(tcp_ipv4_with_opts(
                        SocketAddrV4::new(Self::CLI_IP, self.filler_ports[2]),
                        dst,
                        120_000,
                        0,
                        SYN,
                        &SYN_MSS_OPT,
                        &[],
                    ));
                    w0.incoming.push(tcp_ipv4_with_opts(
                        csrc,
                        dst,
                        Self::BASE_ISNS[0],
                        0,
                        SYN,
                        &SYN_MSS_OPT,
                        &[],
                    ));
                    w0.incoming.push(tcp_ipv4_with_opts(
                        csrc,
                        dst,
                        Self::BASE_ISNS[0].wrapping_add(1),
                        cookie_acks[0],
                        ACK,
                        &[],
                        &[],
                    ));
                }
                FlowOwnershipAction::SendOverflowStartToW0 => {
                    overflow_start_sent = true;
                    let csrc = SocketAddrV4::new(Self::CLI_IP, self.client_ports[0]);
                    w0.incoming.push(tcp_ipv4_with_opts(
                        csrc,
                        dst,
                        Self::BASE_ISNS[0].wrapping_add(1),
                        cookie_acks[0],
                        ACK | PSH,
                        &[],
                        self.expected_leg3_payload(0),
                    ));
                }
                FlowOwnershipAction::DriveW0 { rx_budget } => {
                    now += MS;
                    w0_needs_close_reclaim = false;
                    w0.network
                        .drive_step(now, WorkBudget::new(rx_budget, 32, 32, 32));
                    count_rsts(w0.sent(), &mut server_rst_count);
                    harvest_worker(
                        0,
                        &mut w0,
                        l0,
                        &self.client_ports,
                        &mut accepted_counts,
                        &mut accepted_worker,
                        &mut accepted_conns,
                        &mut delivered_bytes,
                        &mut w0_needs_close_reclaim,
                    );
                }
                FlowOwnershipAction::DriveW1 { rx_budget } => {
                    let before_sf = flows.internal_snapshot();
                    let before_handed_off = w1.network.stack_counters().handed_off;
                    let before_drops = w1.network.stack_counters().handoffs_dropped;
                    let c0_key = SharedFlows::flow_key_for_test(
                        dst,
                        SocketAddrV4::new(Self::CLI_IP, self.client_ports[0]),
                    );

                    // Detect CAP=2 full-inbox RequeueSelf preconditions before W1 drains.
                    let cap2_requeue_pre = self.scenario == FlowOwnershipScenario::Cap2RequeuePingPong
                        && before_sf.slots[1].inbox.len() == 2
                        && before_sf.slots[0].pending.iter().any(|p| {
                            p.key == c0_key
                                && p.target == Some(1)
                                && p.member_refs(1) == 2
                                && before_sf.slots[1].inbox[0].pending_cookie
                                && before_sf.slots[1].inbox[0].cookie_hops < p.target_gen
                        });

                    // Detect budget-2 direct-RX race precondition (Flow 1 CookieAck still in W1
                    // inbox after take_handoffs(1) while Flow 1 Data sits on W1 direct RX).
                    let direct_rx_b2_pre = self.scenario == FlowOwnershipScenario::DirectRxBudget2Migration
                        && rx_budget == 2
                        && before_sf.slots[1].inbox.len() >= 2
                        && !w1.incoming.is_empty()
                        && {
                            let c1_key = SharedFlows::flow_key_for_test(
                                dst,
                                SocketAddrV4::new(Self::CLI_IP, self.client_ports[1]),
                            );
                            before_sf.slots[1].inbox[1].key == Some(c1_key)
                                && before_sf.slots[1].inbox[1].pending_cookie
                        };

                    // Detect Overflow stale-held-ACK drain after W0 already accepted!
                    let stale_held_after_w0_pre = self.scenario == FlowOwnershipScenario::OverflowSynRelease
                        && accepted_worker[0] == Some(0)
                        && before_sf.slots[0].redirects.is_empty()
                        && before_sf.slots[1]
                            .inbox
                            .iter()
                            .any(|h| h.key == Some(c0_key) && h.held && !h.syn);

                    let had_redirect_before = before_sf.slots[0]
                        .redirects
                        .iter()
                        .any(|&(k, holder)| k == c0_key && holder == 1);

                    now += MS;
                    w1_needs_close_reclaim = false;
                    w1.network
                        .drive_step(now, WorkBudget::new(rx_budget, 32, 32, 32));
                    count_rsts(w1.sent(), &mut server_rst_count);
                    harvest_worker(
                        1,
                        &mut w1,
                        l1,
                        &self.client_ports,
                        &mut accepted_counts,
                        &mut accepted_worker,
                        &mut accepted_conns,
                        &mut delivered_bytes,
                        &mut w1_needs_close_reclaim,
                    );

                    let after_sf = flows.internal_snapshot();
                    if cap2_requeue_pre
                        && w1.network.stack_counters().handed_off > before_handed_off
                        && w1.network.stack_counters().handoffs_dropped == before_drops
                    {
                        saw_cap2_full_inbox_requeue_self = true;
                    }
                    if direct_rx_b2_pre && w1.incoming.is_empty() {
                        saw_direct_rx_while_pending_in_inbox_budget2 = true;
                    }
                    if self.scenario == FlowOwnershipScenario::OverflowSynRelease
                        && had_redirect_before
                        && after_sf.slots[0].redirects.is_empty()
                        && after_sf.slots[1]
                            .inbox
                            .iter()
                            .any(|h| h.key == Some(c0_key) && h.held && !h.syn)
                    {
                        saw_overflow_syn_released_redirect_with_stale_held_ack = true;
                    }
                    if stale_held_after_w0_pre && after_sf.slots[1].inbox.is_empty() {
                        saw_w0_accepted_then_w1_drained_stale_held_ack = true;
                    }
                }
            }
        }

        let shared_flows = flows.internal_snapshot();
        let w0_net = w0.network.internal_snapshot();
        let w1_net = w1.network.internal_snapshot();
        let ep_states: Vec<(Option<ObsState>, Option<ObsState>)> = self
            .client_ports
            .iter()
            .map(|&p| {
                let peer = SocketAddr::new(IpAddr::V4(Self::CLI_IP), p);
                (
                    w0.network.endpoint_tuple_state(Self::LISTEN_PORT, peer).map(ObsState::from),
                    w1.network.endpoint_tuple_state(Self::LISTEN_PORT, peer).map(ObsState::from),
                )
            })
            .collect();
        let c0 = w0.network.stack_counters();
        let c1 = w1.network.stack_counters();

        FlowOwnershipSnapshot {
            shared_flows,
            w0_net,
            w1_net,
            listener_phase,
            w0_rx_wire: Self::wire_summary(&w0.incoming),
            w1_rx_wire: Self::wire_summary(&w1.incoming),
            ep_states,
            accepted_counts,
            accepted_worker,
            delivered_bytes,
            cookie_ack_sent,
            data_sent,
            rst_sent,
            overflow_batch_queued,
            overflow_start_sent,
            w0_needs_close_reclaim,
            w1_needs_close_reclaim,
            server_rst_count,
            cpu_backlog_drops: c0.drops[DropReason::CpuBacklog] + c1.drops[DropReason::CpuBacklog],
            no_socket_drops: c0.drops[DropReason::NoSocket] + c1.drops[DropReason::NoSocket],
            redirect_full_drops: c0.drops[DropReason::RedirectTableFull]
                + c1.drops[DropReason::RedirectTableFull],
            handoffs_dropped: c0.handoffs_dropped + c1.handoffs_dropped,
            saw_cap2_full_inbox_requeue_self,
            saw_direct_rx_while_pending_in_inbox_budget2,
            saw_overflow_syn_released_redirect_with_stale_held_ack,
            saw_w0_accepted_then_w1_drained_stale_held_ack,
        }
    }
}

impl Model for RealFlowOwnershipBfsModel {
    type State = FlowOwnershipReplayState;
    type Action = FlowOwnershipAction;

    fn init_states(&self) -> Vec<Self::State> {
        let trace = Vec::new();
        let snapshot = self.replay(&trace);
        vec![FlowOwnershipReplayState { snapshot, trace }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        let w0_inbox_len = s.shared_flows.slots[0].inbox.len();
        let w1_inbox_len = s.shared_flows.slots[1].inbox.len();

        // 1. Monotone listener migration phases.
        match self.scenario {
            FlowOwnershipScenario::Cap2RequeuePingPong => match s.listener_phase {
                0 => actions.push(FlowOwnershipAction::OpenW0),
                1 => actions.push(FlowOwnershipAction::CloseW1),
                2 => actions.push(FlowOwnershipAction::ReopenW1),
                3 => actions.push(FlowOwnershipAction::CloseW0),
                _ => {}
            },
            FlowOwnershipScenario::DirectRxBudget2Migration => match s.listener_phase {
                0 => actions.push(FlowOwnershipAction::OpenW0),
                1 => actions.push(FlowOwnershipAction::CloseW1),
                _ => {}
            },
            FlowOwnershipScenario::OverflowSynRelease => {
                if s.listener_phase == 0 && s.overflow_batch_queued {
                    actions.push(FlowOwnershipAction::OpenW0);
                }
            }
        }

        // 2. Client packet injections.
        match self.scenario {
            FlowOwnershipScenario::Cap2RequeuePingPong => {
                if !s.cookie_ack_sent[0] {
                    actions.push(FlowOwnershipAction::SendCookieAckToW0(0));
                } else if !s.data_sent[0] && !s.rst_sent[0] {
                    actions.push(FlowOwnershipAction::SendDataToW0(0));
                    if s.w0_rx_wire.is_empty() {
                        actions.push(FlowOwnershipAction::SendDataToW1Direct(0));
                    }
                }
                let data_done_or_not_sent = !s.data_sent[0]
                    || s.delivered_bytes[0].len()
                        == self.expected_leg3_payload(0).len()
                            + self.expected_data_payload(0).len();
                if s.accepted_counts[0] > 0 && !s.rst_sent[0] && data_done_or_not_sent {
                    actions.push(FlowOwnershipAction::SendRstToW0(0));
                }
            }
            FlowOwnershipScenario::DirectRxBudget2Migration => {
                if !s.cookie_ack_sent[0] {
                    actions.push(FlowOwnershipAction::SendCookieAckToW0(0));
                } else if !s.cookie_ack_sent[1] {
                    actions.push(FlowOwnershipAction::SendCookieAckToW0(1));
                } else if !s.data_sent[1] && s.w0_rx_wire.is_empty() {
                    actions.push(FlowOwnershipAction::SendDataToW1Direct(1));
                }
            }
            FlowOwnershipScenario::OverflowSynRelease => {
                if !s.overflow_batch_queued {
                    actions.push(FlowOwnershipAction::QueueOverflowBatchAtW0);
                } else if !s.overflow_start_sent {
                    actions.push(FlowOwnershipAction::SendOverflowStartToW0);
                } else if !s.data_sent[0] && s.w0_rx_wire.is_empty() {
                    actions.push(FlowOwnershipAction::SendDataToW0(0));
                }
            }
        }

        // 3. Worker drives (full + targeted partial budgets where partial differs from full).
        let w0_has_work = !s.w0_rx_wire.is_empty()
            || w0_inbox_len != 0
            || s.w0_net.maintain_len != 0
            || s.w0_needs_close_reclaim
            || s.w0_net.live_listeners.iter().any(|l| l.3);
        if w0_has_work {
            actions.push(FlowOwnershipAction::DriveW0 { rx_budget: 8 });
            if self.scenario == FlowOwnershipScenario::Cap2RequeuePingPong && w0_inbox_len >= 2 {
                actions.push(FlowOwnershipAction::DriveW0 { rx_budget: 1 });
            }
        }

        let w1_has_work = !s.w1_rx_wire.is_empty()
            || w1_inbox_len != 0
            || s.w1_net.maintain_len != 0
            || s.w1_needs_close_reclaim
            || s.w1_net.live_listeners.iter().any(|l| l.3);
        if w1_has_work {
            actions.push(FlowOwnershipAction::DriveW1 { rx_budget: 8 });
            if self.scenario == FlowOwnershipScenario::Cap2RequeuePingPong {
                if w1_inbox_len >= 2 {
                    actions.push(FlowOwnershipAction::DriveW1 { rx_budget: 1 });
                }
                if w1_inbox_len >= 1 && !s.w1_rx_wire.is_empty() {
                    actions.push(FlowOwnershipAction::DriveW1 { rx_budget: 2 });
                }
            } else if self.scenario == FlowOwnershipScenario::DirectRxBudget2Migration {
                if w1_inbox_len >= 2 && !s.w1_rx_wire.is_empty() {
                    actions.push(FlowOwnershipAction::DriveW1 { rx_budget: 2 });
                }
            } else if self.scenario == FlowOwnershipScenario::OverflowSynRelease
                && w1_inbox_len >= 3
            {
                actions.push(FlowOwnershipAction::DriveW1 { rx_budget: 4 });
            }
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = self.replay(&trace);
        Some(FlowOwnershipReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::always("unique_owner_across_workers", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                (0..m.flow_count).all(|f| {
                    let (s0, s1) = snap.ep_states[f];
                    let live0 = usize::from(s0.is_some_and(|st| st != ObsState::Closed));
                    let live1 = usize::from(s1.is_some_and(|st| st != ObsState::Closed));
                    live0 + live1 <= 1 && snap.accepted_counts[f] <= 1
                })
            }),
            Property::always("no_spurious_rst", |_: &Self, s: &Self::State| {
                s.snapshot.server_rst_count == 0
            }),
            Property::always("no_cpu_backlog_or_handoff_drop", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                snap.cpu_backlog_drops == 0
                    && snap.no_socket_drops == 0
                    && snap.redirect_full_drops == 0
                    && snap.handoffs_dropped == 0
            }),
            Property::always("shared_flows_debt_and_pending_ref_conservation", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                check_shared_flows_conservation(&snap.shared_flows, &snap.w0_net, &snap.w1_net)
            }),
            Property::always("strict_fifo_and_complete_delivery", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let quiescent = snap.w0_rx_wire.is_empty()
                    && snap.w1_rx_wire.is_empty()
                    && snap.shared_flows.slots.iter().all(|sl| sl.inbox.is_empty());
                for f in 0..m.flow_count {
                    let has_leg3 = match m.scenario {
                        FlowOwnershipScenario::OverflowSynRelease => snap.overflow_start_sent,
                        _ => snap.cookie_ack_sent[f],
                    };
                    let expected = m.expected_full_payload(f, has_leg3, snap.data_sent[f]);
                    if !expected.starts_with(&snap.delivered_bytes[f]) {
                        return false;
                    }
                    if quiescent
                        && !snap.rst_sent[f]
                        && snap.cookie_ack_sent[f]
                        && (snap.accepted_counts[f] != 1 || snap.delivered_bytes[f] != expected)
                    {
                        return false;
                    }
                }
                true
            }),
        ];

        match self.scenario {
            FlowOwnershipScenario::Cap2RequeuePingPong => {
                props.push(Property::sometimes(
                    "reached_cap2_full_inbox_requeue_self_and_delivery",
                    |m: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.saw_cap2_full_inbox_requeue_self
                            && snap.accepted_counts[0] == 1
                            && snap.delivered_bytes[0] == m.expected_full_payload(0, true, true)
                    },
                ));
                props.push(Property::sometimes(
                    "reached_migration_w1_to_w0_accepted",
                    |m: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.accepted_worker[0] == Some(0)
                            && snap.delivered_bytes[0] == m.expected_full_payload(0, true, true)
                    },
                ));
                props.push(Property::sometimes(
                    "reached_pingpong_w1_to_w0_to_w1_accepted",
                    |m: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.listener_phase == 4
                            && snap.accepted_worker[0] == Some(1)
                            && snap.delivered_bytes[0] == m.expected_full_payload(0, true, true)
                    },
                ));
                props.push(Property::sometimes(
                    "reached_rst_cleans_up_redirect_and_pending",
                    |_: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.rst_sent[0]
                            && snap.w0_rx_wire.is_empty()
                            && snap.w1_rx_wire.is_empty()
                            && snap.shared_flows.slots.iter().all(|sl| {
                                sl.inbox.is_empty()
                                    && sl.redirects.is_empty()
                                    && sl.pending.is_empty()
                            })
                            && snap.w1_net.holding_flows == 0
                            && snap.ep_states[0] == (None, None)
                    },
                ));
            }
            FlowOwnershipScenario::DirectRxBudget2Migration => {
                props.push(Property::sometimes(
                    "reached_direct_rx_while_pending_in_inbox_budget2",
                    |m: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.saw_direct_rx_while_pending_in_inbox_budget2
                            && snap.accepted_counts == [1, 1]
                            && snap.delivered_bytes[0] == m.expected_full_payload(0, true, false)
                            && snap.delivered_bytes[1] == m.expected_full_payload(1, true, true)
                    },
                ));
                props.push(Property::sometimes(
                    "reached_both_flows_accepted_after_migration_to_w0",
                    |m: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.listener_phase == 2
                            && snap.accepted_worker == [Some(0), Some(0)]
                            && snap.delivered_bytes[0] == m.expected_full_payload(0, true, false)
                            && snap.delivered_bytes[1] == m.expected_full_payload(1, true, true)
                    },
                ));
                props.push(Property::sometimes(
                    "reached_both_flows_accepted_on_w1",
                    |m: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.accepted_worker == [Some(1), Some(1)]
                            && snap.delivered_bytes[0] == m.expected_full_payload(0, true, false)
                            && snap.delivered_bytes[1] == m.expected_full_payload(1, true, true)
                    },
                ));
            }
            FlowOwnershipScenario::OverflowSynRelease => {
                props.push(Property::sometimes(
                    "reached_overflow_syn_released_redirect_with_stale_held_ack",
                    |_: &Self, s: &Self::State| {
                        s.snapshot.saw_overflow_syn_released_redirect_with_stale_held_ack
                    },
                ));
                props.push(Property::sometimes(
                    "reached_w0_accepted_then_w1_drained_stale_held_ack_safely",
                    |m: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.saw_w0_accepted_then_w1_drained_stale_held_ack
                            && snap.accepted_worker[0] == Some(0)
                            && snap.accepted_counts[0] == 1
                            && snap.delivered_bytes[0] == m.expected_full_payload(0, true, true)
                            && snap.shared_flows.slots[0].redirects.is_empty()
                    },
                ));
                props.push(Property::sometimes(
                    "reached_w1_accepted_overflow_flow",
                    |m: &Self, s: &Self::State| {
                        let snap = &s.snapshot;
                        snap.accepted_worker[0] == Some(1)
                            && snap.delivered_bytes[0] == m.expected_full_payload(0, true, true)
                    },
                ));
            }
        }
        props
    }
}

#[test]
fn l4_real_flow_ownership_cap2_requeue_pingpong_bfs() {
    let model = RealFlowOwnershipBfsModel::new(FlowOwnershipScenario::Cap2RequeuePingPong);
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 50, "expected nontrivial CAP=2 ping-pong L4 state space, got {states}");
    eprintln!(
        "[L4 BFS 2a: RealFlowOwnershipBfsModel Cap2RequeuePingPong] proved 5 safety/conservation + 4 sometimes witnesses across {states} unique canonical states"
    );
}

#[test]
fn l4_real_flow_ownership_direct_rx_budget2_migration_bfs() {
    let model = RealFlowOwnershipBfsModel::new(FlowOwnershipScenario::DirectRxBudget2Migration);
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 50, "expected nontrivial budget-2 direct-RX L4 state space, got {states}");
    eprintln!(
        "[L4 BFS 2b: RealFlowOwnershipBfsModel DirectRxBudget2Migration] proved 5 safety/conservation + 3 sometimes witnesses across {states} unique canonical states"
    );
}

#[test]
fn l4_real_flow_ownership_overflow_syn_release_bfs() {
    let model = RealFlowOwnershipBfsModel::new(FlowOwnershipScenario::OverflowSynRelease);
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 50, "expected nontrivial Overflow-SYN release L4 state space, got {states}");
    eprintln!(
        "[L4 BFS 2c: RealFlowOwnershipBfsModel OverflowSynRelease] proved 5 safety/conservation + 3 sometimes witnesses across {states} unique canonical states"
    );
}

// =============================================================================
// L4 BFS 3 — Real `Network + SharedFlows + RetainedQueue` Per-Owner FIFO,
// O(1) Budget-1 Fairness, and Buffer Conservation (replaces legacy RetainedModel)
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum RetainedL4Action {
    RetainPacket(usize),
    UnblockTx(usize),
    Replay(usize),
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct RetainedL4Snapshot {
    retained: RetainedQueueInternalSnap,
    shared_flows: SharedFlowsInternalSnap,
    receive_free_len: usize,
    retained_counter: usize,
    tx_pending: usize,
    owner_core_keys: [(usize, u64); 3],
    is_output_reserved: [bool; 3],
    blocked_mask: u8,
    sent: [u8; 3],
    delivered: [Vec<u8>; 3],
    consecutive_unblocked_budget1_stalls: u8,
    handoff_retained_once: bool,
    delivered_sibling_while_two_multi_blocked_at_b1: bool,
}

#[derive(Clone, Debug)]
struct RetainedL4ReplayState {
    snapshot: RetainedL4Snapshot,
    trace: Vec<RetainedL4Action>,
}

impl PartialEq for RetainedL4ReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for RetainedL4ReplayState {}
impl std::hash::Hash for RetainedL4ReplayState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

#[derive(Clone, Debug)]
struct RealRetainedQueueBfsModel {
    client_ports: [u16; 3],
}

impl RealRetainedQueueBfsModel {
    const SRV_IP: Ipv4Addr = Ipv4Addr::new(10, 94, 0, 10);
    const CLI_IP: Ipv4Addr = Ipv4Addr::new(10, 94, 0, 99);
    const LISTEN_PORT: u16 = 8080;
    const RETAINED_CAP: usize = 8;
    const MAX_PKTS: [u8; 3] = [2, 2, 1];
    const BASE_ISNS: [u32; 3] = [100_000, 200_000, 300_000];
    const EXPECTED: [&'static [u8]; 3] = [b"0a0b", b"1a1b", b"2a"];

    fn make_flows() -> SharedFlows {
        SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..16).map(|i| i % 2).collect(),
            },
            SharedFlowLimits {
                members: 2,
                inbox_packets: 8,
                packet_bytes: 576,
                redirected_flows: 4,
                memory_batch_bytes: 0,
                ..SharedFlowLimits::default()
            },
        )
        .unwrap()
    }

    fn new() -> Self {
        let flows = Self::make_flows();
        let make_cfg = || {
            let mut cfg = fast_bfs_config(Self::SRV_IP, SynCookies::Off);
            cfg.retained_receive_packets = Some(Self::RETAINED_CAP);
            cfg
        };
        let _w0 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_cfg(), w, [71; 32], 0, None, &flows, 0)
        })
        .unwrap();
        let _w1 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_cfg(), w, [72; 32], 0, None, &flows, 1)
        })
        .unwrap();
        let dst = SocketAddrV4::new(Self::SRV_IP, Self::LISTEN_PORT);
        let ports: Vec<u16> = (51_000..)
            .filter(|&p| flows.owner(dst, SocketAddrV4::new(Self::CLI_IP, p)) == Some(0))
            .take(3)
            .collect();
        Self { client_ports: [ports[0], ports[1], ports[2]] }
    }

    fn payload_piece(owner: usize, seq_idx: u8) -> &'static [u8] {
        let start = usize::from(seq_idx) * 2;
        &Self::EXPECTED[owner][start..start + 2]
    }

    fn replay(&self, trace: &[RetainedL4Action]) -> RetainedL4Snapshot {
        let flows = Self::make_flows();
        let make_cfg = || {
            let mut cfg = fast_bfs_config(Self::SRV_IP, SynCookies::Off);
            cfg.retained_receive_packets = Some(Self::RETAINED_CAP);
            cfg
        };
        let mut w0 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_cfg(), w, [71; 32], 0, None, &flows, 0)
        })
        .unwrap();
        let mut w1 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_cfg(), w, [72; 32], 0, None, &flows, 1)
        })
        .unwrap();

        let dst = SocketAddrV4::new(Self::SRV_IP, Self::LISTEN_PORT);
        let l0 = w0.network.listen(Self::LISTEN_PORT, 8).unwrap();
        let mut now = MS;

        // Real prelude: establish 3 TCP connections on W0 and acquire real output reservations.
        let mut conns = [None::<ConnId>; 3];
        let mut next_seq = [0u32; 3];
        let mut ack_num = [0u32; 3];
        for i in 0..3 {
            let src = SocketAddrV4::new(Self::CLI_IP, self.client_ports[i]);
            w0.incoming.push(tcp_ipv4_with_opts(
                src,
                dst,
                Self::BASE_ISNS[i],
                0,
                SYN,
                &SYN_MSS_OPT,
                &[],
            ));
            now += MS;
            w0.step(now);
            let sa = w0.sent().into_iter().next().expect("handshake SYN-ACK");
            let sa_hdr = parse_ipv4_tcp_header(&sa);
            ack_num[i] = sa_hdr.sequence.wrapping_add(1);
            next_seq[i] = Self::BASE_ISNS[i].wrapping_add(1);
            w0.incoming.push(tcp_ipv4_with_opts(
                src,
                dst,
                next_seq[i],
                ack_num[i],
                ACK,
                &[],
                &[],
            ));
            now += MS;
            w0.step(now);
            let _ = w0.sent();
            let cid = w0.network.accept(l0).expect("accept established connection");
            assert_eq!(
                w0.network.connection_info(cid).unwrap().peer.port(),
                self.client_ports[i]
            );
            conns[i] = Some(cid);
        }
        let conns = [conns[0].unwrap(), conns[1].unwrap(), conns[2].unwrap()];
        let owner_core_keys = [
            w0.network.conn_core_key(conns[0]).unwrap(),
            w0.network.conn_core_key(conns[1]).unwrap(),
            w0.network.conn_core_key(conns[2]).unwrap(),
        ];

        // Block TX on all 3 connections and hold real Endpoint output reservations.
        let mut blocked_mask = 0b111u8;
        w0.ctrl.set_blocked_ports(blocked_mask, self.client_ports);
        for &cid in &conns {
            w0.network
                .write_whole(cid, b"hold", WriteOptions::default());
        }
        now += MS;
        let rep = w0.drive(now);
        assert!(rep.tx_blocked);
        let _ = w0.sent();
        for &cid in &conns {
            assert!(w0.network.is_conn_output_reserved(cid));
        }

        let mut sent = [0u8; 3];
        let mut delivered = [Vec::<u8>::new(), Vec::<u8>::new(), Vec::<u8>::new()];
        let mut consecutive_unblocked_budget1_stalls = 0u8;
        let mut handoff_retained_once = false;
        let mut delivered_sibling_while_two_multi_blocked_at_b1 = false;

        let drain_reads = |w0: &mut MockStation, delivered: &mut [Vec<u8>; 3]| -> usize {
            let mut added = 0usize;
            for i in 0..3 {
                let chunk = read_all(&mut w0.network, conns[i]);
                added += chunk.len();
                delivered[i].extend_from_slice(&chunk);
            }
            added
        };

        for &act in trace {
            match act {
                RetainedL4Action::RetainPacket(owner) => {
                    let seq_idx = sent[owner];
                    let piece = Self::payload_piece(owner, seq_idx);
                    let src = SocketAddrV4::new(Self::CLI_IP, self.client_ports[owner]);
                    let pkt = tcp_ipv4_with_opts(
                        src,
                        dst,
                        next_seq[owner],
                        ack_num[owner],
                        ACK | PSH,
                        &[],
                        piece,
                    );
                    next_seq[owner] = next_seq[owner].wrapping_add(piece.len() as u32);
                    sent[owner] += 1;
                    if owner == 2 {
                        // Route owner 2's packet via sibling W1 -> SharedFlows inbox -> W0.retained!
                        w1.incoming.push(pkt);
                        now += MS;
                        w1.step(now);
                        let _ = w1.sent();
                    } else {
                        w0.incoming.push(pkt);
                    }
                    now += MS;
                    w0.network
                        .drive_step(now, WorkBudget::new(16, 16, 16, 16));
                    let _ = w0.sent();
                    let added = drain_reads(&mut w0, &mut delivered);
                    if added != 0 {
                        consecutive_unblocked_budget1_stalls = 0;
                    }
                    if owner == 2
                        && w0
                            .network
                            .internal_snapshot()
                            .retained
                            .chains
                            .iter()
                            .any(|(k, _, _)| *k == owner_core_keys[2])
                    {
                        handoff_retained_once = true;
                    }
                }
                RetainedL4Action::UnblockTx(owner) => {
                    blocked_mask &= !(1u8 << owner);
                    w0.ctrl.set_blocked_ports(blocked_mask, self.client_ports);
                    now += MS;
                    w0.network
                        .drive_step(now, WorkBudget::new(0, 16, 16, 16));
                    let _ = w0.sent();
                    assert!(!w0.network.is_conn_output_reserved(conns[owner]));
                    consecutive_unblocked_budget1_stalls = 0;
                }
                RetainedL4Action::Replay(budget) => {
                    let pre_snap = w0.network.internal_snapshot();
                    let had_unblocked_retained = (0..3).any(|i| {
                        (blocked_mask & (1u8 << i)) == 0
                            && pre_snap
                                .retained
                                .chains
                                .iter()
                                .any(|(k, _, items)| *k == owner_core_keys[i] && !items.is_empty())
                    });
                    let pre_owner2_len = delivered[2].len();
                    now += MS;
                    w0.network
                        .drive_step(now, WorkBudget::new(budget, 16, 16, 16));
                    let _ = w0.sent();
                    let added = drain_reads(&mut w0, &mut delivered);
                    if budget == 1 && had_unblocked_retained {
                        if added == 0 {
                            consecutive_unblocked_budget1_stalls =
                                consecutive_unblocked_budget1_stalls.saturating_add(1);
                        } else {
                            consecutive_unblocked_budget1_stalls = 0;
                        }
                    } else {
                        consecutive_unblocked_budget1_stalls = 0;
                    }
                    if budget == 1
                        && pre_owner2_len == 0
                        && delivered[2].len() == 2
                        && blocked_mask == 0b011
                        && w0.network.internal_snapshot().retained.total == 4
                    {
                        delivered_sibling_while_two_multi_blocked_at_b1 = true;
                    }
                }
            }
        }

        let w0_net = w0.network.internal_snapshot();
        let is_output_reserved = [
            w0.network.is_conn_output_reserved(conns[0]),
            w0.network.is_conn_output_reserved(conns[1]),
            w0.network.is_conn_output_reserved(conns[2]),
        ];
        RetainedL4Snapshot {
            retained: w0_net.retained,
            shared_flows: flows.internal_snapshot(),
            receive_free_len: w0_net.receive_free_len,
            retained_counter: w0.network.stack_counters().retained_input,
            tx_pending: w0_net.tx_pending,
            owner_core_keys,
            is_output_reserved,
            blocked_mask,
            sent,
            delivered,
            consecutive_unblocked_budget1_stalls,
            handoff_retained_once,
            delivered_sibling_while_two_multi_blocked_at_b1,
        }
    }
}

impl Model for RealRetainedQueueBfsModel {
    type State = RetainedL4ReplayState;
    type Action = RetainedL4Action;

    fn init_states(&self) -> Vec<Self::State> {
        let trace = Vec::new();
        let snapshot = self.replay(&trace);
        vec![RetainedL4ReplayState { snapshot, trace }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        for owner in 0..3 {
            if s.sent[owner] < Self::MAX_PKTS[owner] && (s.blocked_mask & (1u8 << owner)) != 0 {
                actions.push(RetainedL4Action::RetainPacket(owner));
            }
            if (s.blocked_mask & (1u8 << owner)) != 0 && s.sent[owner] > 0 {
                actions.push(RetainedL4Action::UnblockTx(owner));
            }
        }
        if s.retained.total > 0 {
            actions.push(RetainedL4Action::Replay(1));
            if s.retained.total >= 2 {
                actions.push(RetainedL4Action::Replay(2));
            }
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = self.replay(&trace);
        Some(RetainedL4ReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("strict_per_owner_fifo", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                for i in 0..3 {
                    if !Self::EXPECTED[i].starts_with(&snap.delivered[i])
                        || snap.delivered[i].len() % 2 != 0
                    {
                        return false;
                    }
                }
                // Retained chain items per owner must carry strictly ascending TCP sequence numbers.
                for (_, _, items) in &snap.retained.chains {
                    let mut prev_seq: Option<u32> = None;
                    for (_, bytes, is_icmp) in items {
                        if *is_icmp {
                            continue;
                        }
                        // `bytes` is either a trimmed TCP segment (>=20B) or full IPv4 packet.
                        let seq = if bytes.len() >= 20 && (bytes[0] >> 4) == 4 && bytes.get(9) == Some(&6) {
                            parse_ipv4_tcp_header(bytes).sequence
                        } else if bytes.len() >= 8 {
                            u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
                        } else {
                            return false;
                        };
                        if prev_seq.is_some_and(|p| seq <= p) {
                            return false;
                        }
                        prev_seq = Some(seq);
                    }
                }
                true
            }),
            Property::always("retained_structure_and_buffer_conservation", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let r = &snap.retained;
                if r.total + r.free_len != r.capacity
                    || r.total + snap.receive_free_len != r.capacity
                    || r.capacity != Self::RETAINED_CAP
                    || snap.retained_counter != r.total
                    || r.order.len() != r.chains.len()
                {
                    return false;
                }
                // Bijection: every owner in `order` is unique and appears in `chains` with `in_order`.
                let mut sorted_order = r.order.clone();
                sorted_order.sort_unstable();
                let before_dedup = sorted_order.len();
                sorted_order.dedup();
                if sorted_order.len() != before_dedup {
                    return false;
                }
                let chain_keys: Vec<(usize, u64)> = r.chains.iter().map(|&(k, _, _)| k).collect();
                sorted_order == chain_keys
                    && r.chains.iter().all(|(_, in_order, items)| *in_order && !items.is_empty())
            }),
            Property::always("exact_packet_conservation", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                (0..3).all(|i| {
                    let retained_i = snap
                        .retained
                        .chains
                        .iter()
                        .find_map(|(k, _, items)| (*k == snap.owner_core_keys[i]).then_some(items.len()))
                        .unwrap_or(0);
                    (snap.delivered[i].len() / 2) + retained_i == usize::from(snap.sent[i])
                })
            }),
            Property::always("bounded_progress_no_starvation_at_budget1", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                usize::from(snap.consecutive_unblocked_budget1_stalls)
                    < snap.retained.order.len().max(1)
            }),
            Property::sometimes(
                "reached_all_three_owners_retained_including_shared_handoff",
                |_: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    snap.retained.total == 5
                        && snap.retained.order.len() == 3
                        && snap.handoff_retained_once
                },
            ),
            Property::sometimes(
                "reached_ready_sibling_delivered_at_budget1_past_two_multi_packet_blocked_owners",
                |_: &Self, s: &Self::State| {
                    s.snapshot.delivered_sibling_while_two_multi_blocked_at_b1
                },
            ),
            Property::sometimes(
                "reached_complete_fifo_drain_zero_debt",
                |_: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    snap.sent == Self::MAX_PKTS
                        && snap.delivered[0] == Self::EXPECTED[0]
                        && snap.delivered[1] == Self::EXPECTED[1]
                        && snap.delivered[2] == Self::EXPECTED[2]
                        && snap.retained.total == 0
                        && snap.receive_free_len == Self::RETAINED_CAP
                        && snap.tx_pending == 0
                },
            ),
        ]
    }
}

#[test]
fn l4_real_retained_queue_per_owner_fifo_and_fairness_bfs() {
    let model = RealRetainedQueueBfsModel::new();
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 100, "expected nontrivial RetainedQueue L4 state space, got {states}");
    eprintln!(
        "[L4 BFS 3: RealRetainedQueueBfsModel] proved 4 safety/progress/conservation + 3 sometimes witnesses across {states} unique canonical states"
    );
}

// =============================================================================
// L4 BFS 3b — Real `Network + RetainedQueue + LinkWatch`: Input Without a Place
// or Without Receive Budget While the Link Takes Nothing
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum StillLinkAction {
    /// The peer of a connection sends its next segment, or the one that was dropped again.
    Arrive(usize),
    Drive(LinkAct),
    /// A drive that offers the blocked frames and receives nothing.
    Offer,
    /// The link starts or stops taking frames.
    Flip,
}

/// What a link that stands still does during a drive all the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum LinkAct {
    Nothing,
    TakeOne,
    GiveBufferBack,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct StillLinkSnapshot {
    network: NetworkInternalSnap,
    link_watch: Option<(u64, u64, bool)>,
    tx_turns: (Vec<(usize, Option<usize>)>, Vec<usize>),
    timer_in: Option<u64>,
    /// How long ago the held data went out: its timer can be hidden behind another one.
    data_sent_ago: Option<u64>,
    output_reserved: [bool; 2],
    open: bool,
    /// Flips and acts, of which there is a limited number.
    link_acts: u8,
    /// The connections of the packets in the device, in order.
    device: Vec<usize>,
    retained: [usize; 2],
    arrived: [u8; 2],
    refused: [u8; 2],
    delivered: [Vec<u8>; 2],
    counted: (u64, u64),
    /// How long the last drive had seen the link get nothing done, by what left the network and
    /// what its application read, not by `LinkWatch`.
    quiet: u64,
    waited: bool,
    /// The link took a frame, or gave a buffer back, and every retained packet stayed.
    stayed: [bool; 2],
    served_while_still: bool,
    dropped_early: bool,
    left_too_long: bool,
    not_due: bool,
}

#[derive(Clone, Debug)]
struct StillLinkState {
    snapshot: StillLinkSnapshot,
    trace: Vec<StillLinkAction>,
}

impl PartialEq for StillLinkState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for StillLinkState {}
impl std::hash::Hash for StillLinkState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

/// Two connections; a frame of the first one waits for the link from the start.
#[derive(Clone, Debug)]
struct StillLinkBfsModel {
    places: usize,
    receive: usize,
    /// The time from one drive to the next.
    tick: u64,
    /// Whether there are drives that receive nothing. With them the link can stand still before each
    /// connection had a try.
    offers: bool,
}

impl StillLinkBfsModel {
    const SRV: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 95, 0, 10), 8080);
    const PEERS: [SocketAddrV4; 2] = [
        SocketAddrV4::new(Ipv4Addr::new(10, 95, 0, 99), 51_001),
        SocketAddrV4::new(Ipv4Addr::new(10, 95, 0, 99), 51_002),
    ];
    const EXPECTED: [&'static [u8]; 2] = [b"0a0b", b"1a1b"];
    const STILL: u64 = crate::driver::LINK_STILL_US;
    /// How often the link flips or acts.
    const LINK_ACTS: u8 = 1;

    /// Later than that reception must have gone on. A frame taken is seen by the next drive only.
    fn latest(&self) -> u64 {
        Self::STILL.next_multiple_of(self.tick)
    }

    /// Two drives more.
    fn longest(&self) -> u64 {
        self.latest() + 3 * self.tick
    }

    /// Whether the places can run out.
    fn scarce(&self) -> bool {
        self.places < 4
    }

    fn replay(&self, trace: &[StillLinkAction]) -> StillLinkSnapshot {
        let mut cfg = fast_bfs_config(*Self::SRV.ip(), SynCookies::Off);
        cfg.retained_receive_packets = Some(self.places);
        cfg.tcp.max_connections = 2;
        let mut w = MockStation::build(PacketLayer::Ip, |w| Network::new(cfg, w, [73; 32], 0)).unwrap();
        let listener = w.network.listen(Self::SRV.port(), 2).unwrap();
        let mut now = MS;
        let mut ack = [0u32; 2];
        let conns = [0, 1].map(|i| {
            let segment = |seq, ack, flags, opts: &[u8]| {
                tcp_ipv4_with_opts(Self::PEERS[i], Self::SRV, seq, ack, flags, opts, &[])
            };
            w.incoming.push(segment(1_000, 0, SYN, &SYN_MSS_OPT));
            now += MS;
            w.step(now);
            ack[i] = parse_ipv4_tcp_header(&w.sent()[0]).sequence.wrapping_add(1);
            w.incoming.push(segment(1_001, ack[i], ACK, &[]));
            now += MS;
            w.step(now);
            assert!(w.sent().is_empty());
            w.network.accept(listener).unwrap()
        });
        let keys = conns.map(|id| w.network.conn_core_key(id).unwrap());
        w.ctrl.set_blocked(true);
        w.network.write_whole(conns[0], b"hold", WriteOptions::default());
        now += MS;
        assert!(w.drive(now).tx_blocked);

        let retained_now = |w: &MockStation| {
            let snap = w.network.internal_snapshot().retained;
            keys.map(|key| snap.chains.iter().find(|c| c.0 == key).map_or(0, |c| c.2.len()))
        };
        let (mut open, mut link_acts) = (false, 0u8);
        let mut data_sent = None;
        let mut device = Vec::new();
        let (mut arrived, mut refused) = ([0u8; 2], [0u8; 2]);
        let mut delivered = [Vec::new(), Vec::new()];
        let mut quiet = 0;
        let (mut waited, mut stayed, mut served_while_still) = (false, [false; 2], false);
        let (mut dropped_early, mut left_too_long, mut not_due) = (false, false, false);

        for &action in trace {
            match action {
                StillLinkAction::Arrive(i) => {
                    let at = usize::from(arrived[i] - refused[i]) * 2;
                    w.incoming.push(tcp_ipv4_with_opts(
                        Self::PEERS[i],
                        Self::SRV,
                        1_001 + at as u32,
                        ack[i],
                        ACK | PSH,
                        &[],
                        &Self::EXPECTED[i][at..at + 2],
                    ));
                    arrived[i] += 1;
                    device.push(i);
                }
                StillLinkAction::Flip => {
                    open = !open;
                    link_acts += 1;
                    w.ctrl.set_blocked(!open);
                }
                StillLinkAction::Drive(_) | StillLinkAction::Offer => {
                    let (act, receive) = match action {
                        StillLinkAction::Drive(act) => (act, self.receive),
                        _ => (LinkAct::Nothing, 0),
                    };
                    let before = retained_now(&w);
                    let had = [0, 1].map(|i| before[i] + delivered[i].len() / 2);
                    let still = quiet >= Self::STILL;
                    link_acts += u8::from(act != LinkAct::Nothing);
                    {
                        let mut link = w.ctrl.0.lock().unwrap();
                        link.room = usize::from(act == LinkAct::TakeOne);
                        link.reclaims = usize::from(act == LinkAct::GiveBufferBack);
                    }
                    now += self.tick;
                    w.network.drive_step(now, WorkBudget::new(receive, 16, 16, 16));
                    let sent = w.sent();
                    let submitted = !sent.is_empty();
                    let reclaimed = act == LinkAct::GiveBufferBack;
                    if sent.iter().any(|frame| frame.ends_with(b"hold")) {
                        data_sent = Some(now);
                    }
                    for i in 0..2 {
                        delivered[i].extend(read_all(&mut w.network, conns[i]));
                    }
                    let after = retained_now(&w);
                    let has = [0, 1].map(|i| after[i] + delivered[i].len() / 2);
                    let taken = device.len() - w.incoming.len();
                    // The device holds at most one packet of each connection.
                    for i in device.drain(..taken) {
                        if has[i] == had[i] {
                            refused[i] += 1;
                            dropped_early |= !still;
                        } else {
                            served_while_still |= still && after[i] == before[i];
                        }
                    }
                    waited |= !device.is_empty();
                    // A retained packet delivered is reception, too, and may use up the budget.
                    let received = taken != 0 || (0..2).any(|i| after[i] < before[i]);
                    left_too_long |= receive != 0 && !device.is_empty() && !received && quiet > self.latest();
                    let first = before == [0; 2] && after != [0; 2];
                    let all_stay = before != [0; 2] && (0..2).all(|i| after[i] >= before[i]);
                    stayed[0] |= submitted && all_stay;
                    stayed[1] |= reclaimed && all_stay;
                    quiet = if submitted || reclaimed || first || after == [0; 2] {
                        0
                    } else {
                        (quiet + self.tick).min(self.longest())
                    };
                    not_due |= after != [0; 2] && w.network.next_deadline() != Some(now);
                }
            }
        }

        let c = w.network.stack_counters();
        StillLinkSnapshot {
            network: w.network.internal_snapshot(),
            link_watch: w.network.link_watch_snapshot(),
            tx_turns: w.network.tx_turns_snapshot(),
            timer_in: w.network.timer_deadline().map(|at| at.saturating_sub(now)),
            data_sent_ago: data_sent.map(|at| now - at),
            output_reserved: conns.map(|id| w.network.is_conn_output_reserved(id)),
            open,
            link_acts,
            device,
            retained: retained_now(&w),
            arrived,
            refused,
            delivered,
            counted: (c.drops[DropReason::SocketBacklog], c.discarded),
            quiet,
            waited,
            stayed,
            served_while_still,
            dropped_early,
            left_too_long,
            not_due,
        }
    }
}

impl Model for StillLinkBfsModel {
    type State = StillLinkState;
    type Action = StillLinkAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![StillLinkState { snapshot: self.replay(&[]), trace: Vec::new() }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        for i in 0..2 {
            let accepted = usize::from(s.arrived[i] - s.refused[i]);
            if !s.device.contains(&i) && accepted * 2 < Self::EXPECTED[i].len() && s.refused[i] < 2 {
                actions.push(StillLinkAction::Arrive(i));
            }
        }
        if s.link_acts < Self::LINK_ACTS {
            actions.push(StillLinkAction::Flip);
            if !s.open {
                actions.extend([LinkAct::TakeOne, LinkAct::GiveBufferBack].map(StillLinkAction::Drive));
            }
        }
        // Until nothing but the clock would change, or reception has failed to go on.
        let retained = s.retained != [0; 2];
        if (!s.device.is_empty() && !s.left_too_long)
            || (s.open && (retained || s.output_reserved != [false; 2]))
            || (retained && s.quiet < self.longest())
        {
            actions.push(StillLinkAction::Drive(LinkAct::Nothing));
        }
        if self.offers && retained && s.quiet < self.longest() {
            actions.push(StillLinkAction::Offer);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        Some(StillLinkState { snapshot: self.replay(&trace), trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        fn complete(s: &StillLinkSnapshot) -> bool {
            (0..2).all(|i| s.delivered[i] == StillLinkBfsModel::EXPECTED[i])
        }
        let mut props = vec![
            Property::always("each_connection_in_order", |_: &Self, s: &Self::State| {
                (0..2).all(|i| Self::EXPECTED[i].starts_with(&s.snapshot.delivered[i]))
            }),
            Property::always("every_packet_is_accounted_for", |m: &Self, s: &Self::State| {
                let s = &s.snapshot;
                let dropped = u64::from(s.refused[0] + s.refused[1]);
                s.counted == (dropped, dropped)
                    && s.network.retained.total + s.network.receive_free_len == m.places
                    && (0..2).all(|i| {
                        let waiting = s.device.iter().filter(|&&d| d == i).count();
                        usize::from(s.arrived[i] - s.refused[i])
                            == waiting + s.retained[i] + s.delivered[i].len() / 2
                    })
            }),
            Property::always("nothing_is_dropped_while_the_link_may_still_move", |_: &Self, s: &Self::State| {
                !s.snapshot.dropped_early
            }),
            Property::always("reception_goes_on_once_the_link_stands_still", |_: &Self, s: &Self::State| {
                !s.snapshot.left_too_long
            }),
            Property::always("due_at_once_while_packets_are_retained", |_: &Self, s: &Self::State| {
                !s.snapshot.not_due
            }),
            Property::sometimes("waited_for_the_link_and_lost_nothing", |_: &Self, s: &Self::State| {
                let s = &s.snapshot;
                s.waited && s.refused == [0; 2] && complete(s)
            }),
            Property::sometimes("the_link_took_a_frame_while_every_retained_packet_stayed", |_: &Self, s: &Self::State| {
                s.snapshot.stayed[0]
            }),
            Property::sometimes("the_link_gave_a_buffer_back_while_every_retained_packet_stayed", |_: &Self, s: &Self::State| {
                s.snapshot.stayed[1]
            }),
            Property::sometimes("served_a_connection_while_the_link_stood_still", |_: &Self, s: &Self::State| {
                s.snapshot.served_while_still
            }),
        ];
        if self.scarce() {
            props.push(Property::sometimes("dropped_and_delivered_when_sent_again", |_: &Self, s: &Self::State| {
                let s = &s.snapshot;
                s.refused != [0; 2] && complete(s)
            }));
        }
        props
    }
}

#[test]
fn l4_real_still_link_goes_on_receiving_bfs() {
    // One place, and a receive budget that trying one retained packet again uses up.
    for (places, receive, tick, offers) in [(1, 16, 2 * MS, false), (4, 1, 2 * MS, false), (4, 1, 5 * MS, true)] {
        let model = StillLinkBfsModel { places, receive, tick, offers };
        let checker = model.checker().threads(num_threads()).spawn_bfs().join();
        checker.assert_properties();
        let states = checker.unique_state_count();
        assert!(states > 100, "expected a nontrivial still-link state space, got {states}");
        eprintln!(
            "[L4 BFS 3b: StillLinkBfsModel, {places} places, receive budget {receive}, a drive every {tick} us] proved 5 safety/progress properties, reached every regime, across {states} unique canonical states"
        );
    }
}

// =============================================================================
// L4 BFS 4a — Real `ntcp::Endpoint` Listener Close vs Stateful Half-Open
// Children, Reserved Stateless SYN-ACKs, Delayed Close & Same-4-Tuple Rebind
// (replaces legacy ListenerCloseReservationModel core reservation lifecycle)
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum EndpointCloseAction {
    SynArrive,
    PollReserve,
    CommitOrProbe(usize),
    AbandonAttempt(usize),
    CloseListener,
    RebindAndFreshSyn,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct HeldAttemptObs {
    is_stateless: bool,
    dst_port: u16,
    is_synack: bool,
    owner_gen: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct EndpointCloseSnapshot {
    l1_active: bool,
    l1_closed_ok: bool,
    l1_close_blocked_once: bool,
    last_close_blocked: bool,
    l2_active: bool,
    syns_sent: u8,
    fresh_syn_sent: bool,
    last_poll_was_empty: bool,
    total_polls: u8,
    has_output_reservations: bool,
    has_pending_output: bool,
    has_queued_output: bool,
    held_attempts: Vec<HeldAttemptObs>,
    conn_states: [Option<ObsState>; 3],
    prepare_commit_mismatch: bool,
    post_close_prepared: bool,
    post_close_committed: bool,
    stale_synack_after_close_ok: bool,
    rebind_failed: bool,
    fresh_committed_after_rebind: bool,
    held_stateless_rejected_after_close: bool,
    close_blocked_purged_stateless_then_closed: bool,
}

#[derive(Clone, Debug)]
struct EndpointCloseReplayState {
    snapshot: EndpointCloseSnapshot,
    trace: Vec<EndpointCloseAction>,
}

impl PartialEq for EndpointCloseReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for EndpointCloseReplayState {}
impl std::hash::Hash for EndpointCloseReplayState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

#[derive(Clone, Copy, Debug)]
struct RealEndpointListenerCloseBfsModel;

impl RealEndpointListenerCloseBfsModel {
    const SRV_IP: Ipv4Addr = Ipv4Addr::new(10, 95, 0, 2);
    const CLI_IP: Ipv4Addr = Ipv4Addr::new(10, 95, 0, 1);
    const LISTEN_PORT: u16 = 8080;
    const PRE_PORTS: [u16; 3] = [42_000, 42_001, 42_002];
    const PRE_ISNS: [u32; 3] = [10_000, 20_000, 30_000];
    const FRESH_ISN: u32 = 90_000;

    fn make_syn(sport: u16, seq: u32) -> Vec<u8> {
        let ip_c2s = ntcp::IpMetadata {
            source: IpAddr::V4(Self::CLI_IP),
            destination: IpAddr::V4(Self::SRV_IP),
        };
        let mut buf = [0u8; 64];
        let n = ntcp::wire::encode(
            ip_c2s,
            ntcp::wire::Header {
                source_port: sport,
                destination_port: Self::LISTEN_PORT,
                sequence: seq,
                acknowledgment: 0,
                flags: SYN,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &SYN_MSS_OPT,
            &[],
            &mut buf,
        )
        .unwrap();
        buf[..n].to_vec()
    }

    fn replay(&self, trace: &[EndpointCloseAction]) -> EndpointCloseSnapshot {
        let srv_addr = SocketAddr::new(IpAddr::V4(Self::SRV_IP), Self::LISTEN_PORT);
        let ip_c2s = ntcp::IpMetadata {
            source: IpAddr::V4(Self::CLI_IP),
            destination: IpAddr::V4(Self::SRV_IP),
        };
        let mut cfg = ntcp::EndpointConfig {
            max_connections: 8,
            max_listeners: 4,
            max_control_packets: 8,
            syn_cookies: SynCookies::Overflow,
            ..ntcp::EndpointConfig::default()
        };
        cfg.connection.timestamps = false;
        let mut ep = ntcp::Endpoint::new(cfg, [29; 32], 0, |_| true).unwrap();
        ep.enable_output_reservations_with_capacity(4).unwrap();
        // backlog = 1 -> SYN 0 = stateful child #1, SYN 1 = stateful child #2 (queue full),
        // SYN 2 = stateless cookie SYN-ACK queued in Endpoint.control!
        let mut l1 = Some(ep.listen(srv_addr, 1).unwrap());
        let mut l2: Option<ntcp::ListenerId> = None;

        struct HeldEntry {
            attempt: ntcp::TransmitAttempt,
            obs: HeldAttemptObs,
        }

        let mut now = 10u64;
        let mut syns_sent = 0u8;
        let mut fresh_syn_sent = false;
        let mut l1_closed_ok = false;
        let mut l1_close_blocked_once = false;
        let mut last_close_blocked = false;
        let mut last_poll_was_empty = false;
        let mut total_polls = 0u8;
        let mut held_attempts: Vec<HeldEntry> = Vec::new();
        let mut prepare_commit_mismatch = false;
        let mut post_close_prepared = false;
        let mut post_close_committed = false;
        let mut stale_synack_after_close_ok = false;
        let mut rebind_failed = false;
        let mut fresh_committed_after_rebind = false;
        let mut held_stateless_rejected_after_close = false;
        let mut saw_stateless_purged_while_blocked = false;
        let mut close_blocked_purged_stateless_then_closed = false;

        let mut out = [0u8; 256];
        for &act in trace {
            now += 1;
            match act {
                EndpointCloseAction::SynArrive => {
                    let idx = usize::from(syns_sent);
                    let syn = Self::make_syn(Self::PRE_PORTS[idx], Self::PRE_ISNS[idx]);
                    ep.input(now, ip_c2s, &syn).unwrap();
                    syns_sent += 1;
                    last_poll_was_empty = false;
                }
                EndpointCloseAction::PollReserve => {
                    total_polls += 1;
                    let (polled, att) = ep.poll_reserved_transmit(now, &mut out, 8).unwrap();
                    match (polled.packet, att) {
                        (Some(pkt), Some(attempt)) => {
                            let seg = ntcp::wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
                            let is_synack = (seg.header.flags & (SYN | ACK)) == (SYN | ACK);
                            let is_rst = (seg.header.flags & RST) != 0;
                            if is_rst && (seg.header.flags & SYN) == 0 {
                                // Aborted child RST after close_listener: commit immediately.
                                let _ = ep.accept_transmit(now, attempt).unwrap();
                            } else {
                                let owner_gen = if is_synack
                                    && seg.header.acknowledgment == Self::FRESH_ISN.wrapping_add(1)
                                {
                                    2
                                } else {
                                    if is_synack && l1_closed_ok {
                                        stale_synack_after_close_ok = true;
                                    }
                                    1
                                };
                                held_attempts.push(HeldEntry {
                                    attempt,
                                    obs: HeldAttemptObs {
                                        is_stateless: pkt.connection.is_none(),
                                        dst_port: seg.header.destination_port,
                                        is_synack,
                                        owner_gen,
                                    },
                                });
                            }
                        }
                        _ => {
                            last_poll_was_empty = true;
                        }
                    }
                }
                EndpointCloseAction::CommitOrProbe(idx) => {
                    let h = held_attempts.remove(idx);
                    last_poll_was_empty = false;
                    last_close_blocked = false;
                    let prepared = ep
                        .prepare_transmit_submission(now, h.attempt)
                        .unwrap()
                        .is_some();
                    let committed = ep.accept_transmit(now, h.attempt).unwrap();
                    if prepared != committed {
                        prepare_commit_mismatch = true;
                    }
                    if h.obs.owner_gen == 1 {
                        if l1_closed_ok {
                            if prepared {
                                post_close_prepared = true;
                            }
                            if committed {
                                post_close_committed = true;
                            }
                            if !prepared && !committed && h.obs.is_stateless {
                                held_stateless_rejected_after_close = true;
                            }
                        } else if l1_close_blocked_once
                            && h.obs.is_stateless
                            && !prepared
                            && !committed
                        {
                            saw_stateless_purged_while_blocked = true;
                        }
                    } else if h.obs.owner_gen == 2 && committed && h.obs.is_synack {
                        fresh_committed_after_rebind = true;
                    }
                }
                EndpointCloseAction::AbandonAttempt(idx) => {
                    let h = held_attempts.remove(idx);
                    last_poll_was_empty = false;
                    last_close_blocked = false;
                    let _ = ep.abandon_transmit(h.attempt);
                }
                EndpointCloseAction::CloseListener => {
                    match ep.close_listener(l1.unwrap()) {
                        Ok(()) => {
                            l1 = None;
                            l1_closed_ok = true;
                            last_close_blocked = false;
                            last_poll_was_empty = false;
                            if l1_close_blocked_once && saw_stateless_purged_while_blocked {
                                close_blocked_purged_stateless_then_closed = true;
                            }
                        }
                        Err(ntcp::EndpointError::OutputReserved) => {
                            l1_close_blocked_once = true;
                            last_close_blocked = true;
                            last_poll_was_empty = false;
                        }
                        Err(other) => panic!("unexpected Endpoint::close_listener error: {other:?}"),
                    }
                }
                EndpointCloseAction::RebindAndFreshSyn => {
                    match ep.listen(srv_addr, 1) {
                        Ok(id) => {
                            l2 = Some(id);
                            // Reuse exact same 4-tuple as pre-close SYN #0 with fresh ISN!
                            let syn_fresh = Self::make_syn(Self::PRE_PORTS[0], Self::FRESH_ISN);
                            ep.input(now, ip_c2s, &syn_fresh).unwrap();
                            fresh_syn_sent = true;
                            last_poll_was_empty = false;
                        }
                        Err(_) => {
                            rebind_failed = true;
                        }
                    }
                }
            }
        }

        let conn_states = core::array::from_fn(|i| {
            let tuple = ntcp::Tuple {
                local: srv_addr,
                remote: SocketAddr::new(IpAddr::V4(Self::CLI_IP), Self::PRE_PORTS[i]),
            };
            ep.connection_id(tuple)
                .and_then(|id| ep.state(id).ok())
                .map(ObsState::from)
        });

        EndpointCloseSnapshot {
            l1_active: l1.is_some(),
            l1_closed_ok,
            l1_close_blocked_once,
            last_close_blocked,
            l2_active: l2.is_some(),
            syns_sent,
            fresh_syn_sent,
            last_poll_was_empty,
            total_polls,
            has_output_reservations: ep.has_output_reservations(),
            has_pending_output: ep.has_pending_output(),
            has_queued_output: ep.has_queued_output(),
            held_attempts: held_attempts.into_iter().map(|h| h.obs).collect(),
            conn_states,
            prepare_commit_mismatch,
            post_close_prepared,
            post_close_committed,
            stale_synack_after_close_ok,
            rebind_failed,
            fresh_committed_after_rebind,
            held_stateless_rejected_after_close,
            close_blocked_purged_stateless_then_closed,
        }
    }
}

impl Model for RealEndpointListenerCloseBfsModel {
    type State = EndpointCloseReplayState;
    type Action = EndpointCloseAction;

    fn init_states(&self) -> Vec<Self::State> {
        let trace = Vec::new();
        let snapshot = self.replay(&trace);
        vec![EndpointCloseReplayState { snapshot, trace }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        if s.l1_active {
            if s.syns_sent < 3 {
                actions.push(EndpointCloseAction::SynArrive);
            }
            if !s.last_close_blocked && s.syns_sent > 0 {
                actions.push(EndpointCloseAction::CloseListener);
            }
        } else if s.l1_closed_ok && !s.l2_active {
            actions.push(EndpointCloseAction::RebindAndFreshSyn);
        }
        if !s.last_poll_was_empty
            && s.held_attempts.len() < 3
            && s.total_polls < 8
            && (s.has_queued_output || s.has_pending_output)
        {
            actions.push(EndpointCloseAction::PollReserve);
        }
        for i in 0..s.held_attempts.len() {
            actions.push(EndpointCloseAction::CommitOrProbe(i));
            actions.push(EndpointCloseAction::AbandonAttempt(i));
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = self.replay(&trace);
        Some(EndpointCloseReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no_post_close_prepare_or_commit", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                !snap.post_close_prepared
                    && !snap.post_close_committed
                    && !snap.prepare_commit_mismatch
            }),
            Property::always("no_stale_synack_after_close_ok", |_: &Self, s: &Self::State| {
                !s.snapshot.stale_synack_after_close_ok
            }),
            Property::always("immediate_rebind_succeeds", |_: &Self, s: &Self::State| {
                !s.snapshot.rebind_failed
            }),
            Property::always("reservation_debt_conservation", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                if snap.held_attempts.is_empty() {
                    !snap.has_output_reservations
                } else {
                    true
                }
            }),
            Property::sometimes(
                "reached_close_ok_rejects_held_stateless_attempt",
                |_: &Self, s: &Self::State| s.snapshot.held_stateless_rejected_after_close,
            ),
            Property::sometimes(
                "reached_close_blocked_by_reserved_child_purges_stateless_then_closes",
                |_: &Self, s: &Self::State| s.snapshot.close_blocked_purged_stateless_then_closed,
            ),
            Property::sometimes(
                "reached_close_rebind_and_fresh_commit_reusing_same_4tuple",
                |_: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    snap.l1_closed_ok
                        && snap.l2_active
                        && snap.fresh_committed_after_rebind
                        && !snap.has_output_reservations
                },
            ),
        ]
    }
}

#[test]
fn l4_real_endpoint_listener_close_reservation_bfs() {
    let model = RealEndpointListenerCloseBfsModel;
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 100, "expected nontrivial Endpoint close-reservation L4 state space, got {states}");
    eprintln!(
        "[L4 BFS 4a: RealEndpointListenerCloseBfsModel] proved 4 safety/conservation + 3 sometimes witnesses across {states} unique canonical states"
    );
}

// =============================================================================
// L4 BFS 4b — Real 2-Worker `Network + SharedFlows` Listener Close, TX-Blocked
// Reserved SYN-ACK Cancellation, Immediate Unlisten, Same-4-Tuple Rebind, and
// Bounded Cross-Worker SYN Handoffs (replaces legacy Model #7 + P2 #20b)
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum NetCloseAction {
    BlockW1Tx,
    UnblockW1Tx,
    SendPreSyn,
    CloseListenerW1,
    SendPostCloseSyn,
    RebindListenerW1,
    SendFreshRebindSyn,
    DriveW0,
    DriveW1,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct NetCloseSnapshot {
    shared_flows: SharedFlowsInternalSnap,
    w0_net: NetworkInternalSnap,
    w1_net: NetworkInternalSnap,
    l1_open: bool,
    l1_closed: bool,
    l2_open: bool,
    w1_tx_blocked: bool,
    tx_ever_blocked: bool,
    pre_syns_sent: u8,
    pre_syn_ingested_by_w1: [bool; 2],
    post_close_syn_sent: bool,
    post_close_ingested_before_rebind: bool,
    fresh_rebind_syn_sent: bool,
    w0_rx_len: usize,
    w1_rx_len: usize,
    stale_synack_after_close_ok: bool,
    fresh_synack_seen: bool,
    closed_while_tx_reserved: bool,
    handoff_bound_exceeded: bool,
}

#[derive(Clone, Debug)]
struct NetCloseReplayState {
    snapshot: NetCloseSnapshot,
    trace: Vec<NetCloseAction>,
}

impl PartialEq for NetCloseReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for NetCloseReplayState {}
impl std::hash::Hash for NetCloseReplayState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

#[derive(Clone, Debug)]
struct RealNetworkListenerCloseSharedFlowsBfsModel {
    pre_ports: [u16; 2],
    post_close_port: u16,
}

impl RealNetworkListenerCloseSharedFlowsBfsModel {
    const SRV_IP: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 10);
    const CLI_IP: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 99);
    const LISTEN_PORT: u16 = 8080;
    const PRE_ISNS: [u32; 2] = [10_000, 20_000];
    const POST_ISN: u32 = 30_000;
    const FRESH_ISN: u32 = 90_000;

    fn make_flows() -> SharedFlows {
        SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..16).map(|i| i % 2).collect(),
            },
            SharedFlowLimits {
                members: 2,
                inbox_packets: 8,
                packet_bytes: 576,
                redirected_flows: 4,
                memory_batch_bytes: 0,
                ..SharedFlowLimits::default()
            },
        )
        .unwrap()
    }

    fn new() -> Self {
        let flows = Self::make_flows();
        let _w0 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                fast_bfs_config(Self::SRV_IP, SynCookies::Overflow),
                w,
                [81; 32],
                0,
                None,
                &flows,
                0,
            )
        })
        .unwrap();
        let _w1 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                fast_bfs_config(Self::SRV_IP, SynCookies::Overflow),
                w,
                [82; 32],
                0,
                None,
                &flows,
                1,
            )
        })
        .unwrap();
        let dst = SocketAddrV4::new(Self::SRV_IP, Self::LISTEN_PORT);
        let ports: Vec<u16> = (53_000..)
            .filter(|&p| flows.owner(dst, SocketAddrV4::new(Self::CLI_IP, p)) == Some(0))
            .take(3)
            .collect();
        Self { pre_ports: [ports[0], ports[1]], post_close_port: ports[2] }
    }

    fn replay(&self, trace: &[NetCloseAction]) -> NetCloseSnapshot {
        let flows = Self::make_flows();
        let mut w0 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                fast_bfs_config(Self::SRV_IP, SynCookies::Overflow),
                w,
                [81; 32],
                0,
                None,
                &flows,
                0,
            )
        })
        .unwrap();
        let mut w1 = MockStation::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                fast_bfs_config(Self::SRV_IP, SynCookies::Overflow),
                w,
                [82; 32],
                0,
                None,
                &flows,
                1,
            )
        })
        .unwrap();

        let dst = SocketAddrV4::new(Self::SRV_IP, Self::LISTEN_PORT);
        // backlog = 0 -> SYN 0 = stateful child #1 (fills SYN queue!), SYN 1 = stateless cookie SYN-ACK!
        let mut l1 = Some(w1.network.listen(Self::LISTEN_PORT, 0).unwrap());
        let mut l2: Option<ListenerId> = None;
        let mut now = MS;
        let mut l1_closed = false;
        let mut w1_tx_blocked = false;
        let mut tx_ever_blocked = false;
        let mut pre_syns_sent = 0u8;
        let mut pre_syn_ingested_by_w1 = [false; 2];
        let mut post_close_syn_sent = false;
        let mut post_close_ingested_before_rebind = false;
        let mut fresh_rebind_syn_sent = false;
        let mut stale_synack_after_close_ok = false;
        let mut fresh_synack_seen = false;
        let mut closed_while_tx_reserved = false;

        let inspect_tx = |frames: Vec<Vec<u8>>,
                          l1_closed: bool,
                          l2_open: bool,
                          pre_ingested: [bool; 2],
                          post_ingested: bool,
                          pre_ports: [u16; 2],
                          stale_synack: &mut bool,
                          fresh_synack: &mut bool| {
            for f in frames {
                let hdr = parse_ipv4_tcp_header(&f);
                if (hdr.flags & (SYN | ACK)) == (SYN | ACK) {
                    if l1_closed && !l2_open {
                        *stale_synack = true;
                    } else if l1_closed && l2_open {
                        if (hdr.acknowledgment == Self::PRE_ISNS[0].wrapping_add(1) && pre_ingested[0])
                            || (hdr.acknowledgment == Self::PRE_ISNS[1].wrapping_add(1) && pre_ingested[1])
                            || (hdr.acknowledgment == Self::POST_ISN.wrapping_add(1) && post_ingested)
                        {
                            *stale_synack = true;
                        } else if hdr.destination_port == pre_ports[0]
                            && hdr.acknowledgment == Self::FRESH_ISN.wrapping_add(1)
                        {
                            *fresh_synack = true;
                        }
                    }
                }
            }
        };

        for &act in trace {
            match act {
                NetCloseAction::BlockW1Tx => {
                    w1_tx_blocked = true;
                    tx_ever_blocked = true;
                    w1.ctrl.set_blocked(true);
                }
                NetCloseAction::UnblockW1Tx => {
                    w1_tx_blocked = false;
                    w1.ctrl.set_blocked(false);
                }
                NetCloseAction::SendPreSyn => {
                    let idx = usize::from(pre_syns_sent);
                    w0.incoming.push(tcp_ipv4_with_opts(
                        SocketAddrV4::new(Self::CLI_IP, self.pre_ports[idx]),
                        dst,
                        Self::PRE_ISNS[idx],
                        0,
                        SYN,
                        &SYN_MSS_OPT,
                        &[],
                    ));
                    pre_syns_sent += 1;
                }
                NetCloseAction::CloseListenerW1 => {
                    let tx_before = w1.network.internal_snapshot().tx_pending;
                    if tx_before > 0 {
                        closed_while_tx_reserved = true;
                    }
                    w1.network.close_listener(l1.take().unwrap()).unwrap();
                    l1_closed = true;
                }
                NetCloseAction::SendPostCloseSyn => {
                    post_close_syn_sent = true;
                    w0.incoming.push(tcp_ipv4_with_opts(
                        SocketAddrV4::new(Self::CLI_IP, self.post_close_port),
                        dst,
                        Self::POST_ISN,
                        0,
                        SYN,
                        &SYN_MSS_OPT,
                        &[],
                    ));
                }
                NetCloseAction::RebindListenerW1 => {
                    l2 = Some(w1.network.listen(Self::LISTEN_PORT, 1).unwrap());
                }
                NetCloseAction::SendFreshRebindSyn => {
                    fresh_rebind_syn_sent = true;
                    // Reuse exact same 4-tuple as pre-close SYN #0 with fresh ISN!
                    w0.incoming.push(tcp_ipv4_with_opts(
                        SocketAddrV4::new(Self::CLI_IP, self.pre_ports[0]),
                        dst,
                        Self::FRESH_ISN,
                        0,
                        SYN,
                        &SYN_MSS_OPT,
                        &[],
                    ));
                }
                NetCloseAction::DriveW0 => {
                    now += MS;
                    w0.step(now);
                    inspect_tx(
                        w0.sent(),
                        l1_closed,
                        l2.is_some(),
                        pre_syn_ingested_by_w1,
                        post_close_ingested_before_rebind,
                        self.pre_ports,
                        &mut stale_synack_after_close_ok,
                        &mut fresh_synack_seen,
                    );
                    if post_close_syn_sent && l2.is_none() && w0.incoming.is_empty() {
                        post_close_ingested_before_rebind = true;
                    }
                }
                NetCloseAction::DriveW1 => {
                    now += MS;
                    w1.step(now);
                    inspect_tx(
                        w1.sent(),
                        l1_closed,
                        l2.is_some(),
                        pre_syn_ingested_by_w1,
                        post_close_ingested_before_rebind,
                        self.pre_ports,
                        &mut stale_synack_after_close_ok,
                        &mut fresh_synack_seen,
                    );
                    if l1.is_some()
                        && w0.incoming.is_empty()
                        && flows.internal_snapshot().slots[1].inbox.is_empty()
                    {
                        for i in 0..usize::from(pre_syns_sent) {
                            pre_syn_ingested_by_w1[i] = true;
                        }
                    }
                }
            }
        }

        let shared_flows = flows.internal_snapshot();
        let w0_net = w0.network.internal_snapshot();
        let w1_net = w1.network.internal_snapshot();
        let c0 = w0.network.stack_counters();
        let c1 = w1.network.stack_counters();

        NetCloseSnapshot {
            shared_flows,
            w0_net,
            w1_net,
            l1_open: l1.is_some(),
            l1_closed,
            l2_open: l2.is_some(),
            w1_tx_blocked,
            tx_ever_blocked,
            pre_syns_sent,
            pre_syn_ingested_by_w1,
            post_close_syn_sent,
            post_close_ingested_before_rebind,
            fresh_rebind_syn_sent,
            w0_rx_len: w0.incoming.len(),
            w1_rx_len: w1.incoming.len(),
            stale_synack_after_close_ok,
            fresh_synack_seen,
            closed_while_tx_reserved,
            handoff_bound_exceeded: (c0.handed_off + c1.handed_off) > 5,
        }
    }
}

impl Model for RealNetworkListenerCloseSharedFlowsBfsModel {
    type State = NetCloseReplayState;
    type Action = NetCloseAction;

    fn init_states(&self) -> Vec<Self::State> {
        let trace = Vec::new();
        let snapshot = self.replay(&trace);
        vec![NetCloseReplayState { snapshot, trace }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        let w0_inbox = s.shared_flows.slots[0].inbox.len();
        let w1_inbox = s.shared_flows.slots[1].inbox.len();

        if s.pre_syns_sent == 0 && !s.w1_tx_blocked && !s.tx_ever_blocked && s.l1_open {
            actions.push(NetCloseAction::BlockW1Tx);
        }
        if s.w1_tx_blocked && (s.l1_closed || s.w1_net.tx_pending > 0) {
            actions.push(NetCloseAction::UnblockW1Tx);
        }
        if s.l1_open {
            if s.pre_syns_sent < 2 && s.w0_rx_len == 0 {
                actions.push(NetCloseAction::SendPreSyn);
            }
            if s.pre_syns_sent > 0 && s.w0_rx_len == 0 {
                actions.push(NetCloseAction::CloseListenerW1);
            }
        } else if s.l1_closed && !s.l2_open {
            if !s.post_close_syn_sent {
                actions.push(NetCloseAction::SendPostCloseSyn);
            }
            if !s.post_close_syn_sent || s.post_close_ingested_before_rebind {
                actions.push(NetCloseAction::RebindListenerW1);
            }
        } else if s.l2_open && !s.fresh_rebind_syn_sent {
            actions.push(NetCloseAction::SendFreshRebindSyn);
        }

        if s.w0_rx_len > 0 || w0_inbox > 0 {
            actions.push(NetCloseAction::DriveW0);
        }
        if s.w1_rx_len > 0
            || w1_inbox > 0
            || s.w1_net.maintain_len > 0
            || (!s.w1_tx_blocked && (s.w1_net.tx_pending > 0 || s.w1_net.has_pending_output))
        {
            actions.push(NetCloseAction::DriveW1);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = self.replay(&trace);
        Some(NetCloseReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no_stale_synack_on_wire_after_close_ok", |_: &Self, s: &Self::State| {
                !s.snapshot.stale_synack_after_close_ok
            }),
            Property::always("immediate_shared_flows_unlisten_on_close", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let w1_registered = snap
                    .shared_flows
                    .listening
                    .iter()
                    .any(|&(p, m, _)| p == Self::LISTEN_PORT && m == 1);
                w1_registered == (snap.l1_open || snap.l2_open)
            }),
            Property::always(
                "bounded_syn_handoffs_against_closing_listener",
                |_: &Self, s: &Self::State| !s.snapshot.handoff_bound_exceeded,
            ),
            Property::always("tx_and_shared_flows_debt_conservation", |_: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let pending_count = snap
                    .w1_net
                    .tx_reserved_entries
                    .iter()
                    .filter(|&&(_, held, _)| !held)
                    .count();
                let held_count = snap
                    .w1_net
                    .tx_reserved_entries
                    .iter()
                    .filter(|&&(_, held, _)| held)
                    .count();
                if snap.w1_net.tx_pending != pending_count
                    || snap.w1_net.tx_held != held_count
                    || snap.w0_net.tx_pending != 0
                    || !check_shared_flows_conservation(
                        &snap.shared_flows,
                        &snap.w0_net,
                        &snap.w1_net,
                    )
                {
                    return false;
                }
                let quiescent_closed = snap.l1_closed
                    && !snap.l2_open
                    && !snap.w1_tx_blocked
                    && snap.w0_rx_len == 0
                    && snap.w1_rx_len == 0
                    && snap.shared_flows.slots.iter().all(|sl| sl.inbox.is_empty())
                    && snap.w1_net.maintain_len == 0
                    && !snap.w1_net.has_pending_output;
                if quiescent_closed {
                    return snap.w1_net.tx_pending == 0
                        && !snap.w1_net.has_output_reservations
                        && snap.w1_net.holding_flows == 0
                        && snap.shared_flows.slots[0].redirects.is_empty()
                        && snap.shared_flows.slots[0].pending.is_empty();
                }
                true
            }),
            Property::sometimes(
                "reached_close_while_tx_blocked_with_reserved_synack",
                |_: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    snap.closed_while_tx_reserved
                        && !snap.w1_tx_blocked
                        && snap.w1_net.tx_pending == 0
                        && snap.w1_net.maintain_len == 0
                        && !snap.stale_synack_after_close_ok
                },
            ),
            Property::sometimes(
                "reached_post_close_syn_at_w0_no_bounce",
                |_: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    snap.l1_closed
                        && !snap.l2_open
                        && snap.post_close_ingested_before_rebind
                        && !snap.stale_synack_after_close_ok
                },
            ),
            Property::sometimes(
                "reached_close_rebind_and_fresh_synack_via_shared_flows",
                |_: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    snap.closed_while_tx_reserved
                        && snap.l2_open
                        && snap.fresh_synack_seen
                        && !snap.stale_synack_after_close_ok
                },
            ),
        ]
    }
}

#[test]
fn l4_real_network_listener_close_shared_flows_bfs() {
    let model = RealNetworkListenerCloseSharedFlowsBfsModel::new();
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(
        states > 100,
        "expected nontrivial Network+SharedFlows listener-close L4 state space, got {states}"
    );
    eprintln!(
        "[L4 BFS 4b: RealNetworkListenerCloseSharedFlowsBfsModel] proved 4 safety/conservation + 3 sometimes witnesses across {states} unique canonical states"
    );
}

// =============================================================================
// Deterministic real-code conformance tests (matrices, NOT `stateright` proofs)
// =============================================================================

#[test]
fn model7_real_endpoint_no_stale_synack_after_close_ok_conformance() {
    use ntcp::{
        Endpoint, EndpointConfig, IpMetadata, Ipv4Options, PathFactoryRequest, PathProvider,
        PreparedFactory, PreparedPath, ReceiveIpCapability, RxPacketMetadata,
    };

    struct SimpleManaged {
        service: ntcp_host::path::PathService,
        link: ntcp_host::path::LinkId,
        source: ntcp_host::path::SourceId,
    }
    impl SimpleManaged {
        fn new(local: Ipv4Addr) -> Self {
            use ntcp_host::path::{
                ContextId, InterfaceKey, IpPrefix, Limits, NextHop, PathService, Route,
                ScopedAddress,
            };
            let mut service = PathService::new(
                ContextId::new(78),
                Limits { links: 2, sources: 2, source_owners: 2, routes: 2, paths: 8, clients: 16 },
                [78; 16],
            )
            .unwrap();
            let link = service.register_link(InterfaceKey(1), 1500).unwrap();
            let source = service
                .register_source(ScopedAddress::new(IpAddr::V4(local), None).unwrap(), link)
                .unwrap();
            service
                .add_route(Route {
                    destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                    source: None,
                    dscp: None,
                    link,
                    next_hop: NextHop::OnLink,
                    metric: 0,
                })
                .unwrap();
            Self { service, link, source }
        }
    }
    impl PathProvider for SimpleManaged {
        type Error = ntcp_host::path::Error;
        fn prepare(
            &mut self,
            req: PathFactoryRequest,
        ) -> core::result::Result<PreparedFactory, Self::Error> {
            let (client, snapshot) = self.service.acquire(ntcp_host::path::PathRequest {
                source: self.source,
                destination: ntcp_host::path::ScopedAddress::new(req.tuple.remote.ip(), req.zone)
                    .unwrap(),
                dscp: req.dscp,
            })?;
            Ok(PreparedFactory {
                path: PreparedPath { client, snapshot },
                receive: ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap(),
            })
        }
        fn commit(&mut self, _: PreparedPath, _: ntcp::ConnectionId) {}
        fn cancel(&mut self, p: PreparedPath) {
            let _ = self.service.release(p.client);
        }
        fn receive_capability(&self, ipv6: bool) -> Option<ReceiveIpCapability> {
            (!ipv6).then(|| ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap())
        }
    }

    let srv_ip = Ipv4Addr::new(10, 89, 0, 2);
    let cli_ip = Ipv4Addr::new(10, 89, 0, 1);
    let srv_addr = SocketAddr::new(IpAddr::V4(srv_ip), 8080);
    let ip_c2s = IpMetadata { source: IpAddr::V4(cli_ip), destination: IpAddr::V4(srv_ip) };
    let make_syn = |sport: u16, seq: u32| -> Vec<u8> {
        let mut buf = [0u8; 64];
        let n = ntcp::wire::encode(
            ip_c2s,
            ntcp::wire::Header {
                source_port: sport,
                destination_port: 8080,
                sequence: seq,
                acknowledgment: 0,
                flags: ntcp::wire::SYN,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &SYN_MSS_OPT,
            &[],
            &mut buf,
        )
        .unwrap();
        buf[..n].to_vec()
    };

    let mut violations = Vec::new();
    for managed in [false, true] {
        for mode in [SynCookies::Off, SynCookies::Overflow, SynCookies::Always] {
            for num_syns in [1u16, 2, 3] {
                for rebind in [false, true] {
                    for reserved_mode in [false, true] {
                        if managed && !reserved_mode {
                            continue;
                        }
                        let mut cfg = EndpointConfig {
                            max_connections: 16,
                            max_listeners: 4,
                            max_control_packets: 16,
                            syn_cookies: mode,
                            ..EndpointConfig::default()
                        };
                        cfg.connection.timestamps = false;
                        let mut ep = Endpoint::new(cfg, [19; 32], 0, |_| true).unwrap();
                        let mut prov = managed.then(|| SimpleManaged::new(srv_ip));
                        if let Some(p) = &prov {
                            ep.enable_managed_paths(p.service.context()).unwrap();
                        }
                        if reserved_mode {
                            ep.enable_output_reservations_with_capacity(8).unwrap();
                        }
                        let l1 = ep.listen(srv_addr, 2).unwrap();

                        let mut pre_close_ports = Vec::new();
                        for i in 0..num_syns {
                            let sport = 42_000 + i;
                            pre_close_ports.push(sport);
                            let syn = make_syn(sport, 10_000 + u32::from(i) * 1_000);
                            if let Some(p) = prov.as_mut() {
                                ep.input_with_path_provider(
                                    10 + u64::from(i),
                                    p.link,
                                    ip_c2s,
                                    0,
                                    Ipv4Options::default(),
                                    &syn,
                                    RxPacketMetadata::default(),
                                    0,
                                    p,
                                )
                                .unwrap();
                            } else {
                                ep.input(10 + u64::from(i), ip_c2s, &syn).unwrap();
                            }
                        }

                        ep.close_listener(l1)
                            .expect("close_listener with unreserved children must succeed");

                        let l2 = if rebind {
                            Some(
                                ep.listen(srv_addr, 4)
                                    .expect("immediate rebind after close_listener Ok"),
                            )
                        } else {
                            None
                        };

                        let mut out = [0u8; 256];
                        for step in 0..16u64 {
                            let pkt = if reserved_mode {
                                let (polled, att) = if let Some(p) = prov.as_mut() {
                                    ep.poll_reserved_transmit_with_path_provider(
                                        50 + step,
                                        &mut out,
                                        8,
                                        p,
                                    )
                                    .unwrap()
                                } else {
                                    ep.poll_reserved_transmit(50 + step, &mut out, 8).unwrap()
                                };
                                let Some(pkt) = polled.packet else { break };
                                if let Some(a) = att {
                                    let _ = ep.accept_transmit(50 + step, a).unwrap();
                                }
                                pkt
                            } else {
                                let polled = ep.poll_transmit(50 + step, &mut out, 8).unwrap();
                                let Some(pkt) = polled.packet else { break };
                                pkt
                            };
                            let seg = ntcp::wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
                            let is_synack = (seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK))
                                == (ntcp::wire::SYN | ntcp::wire::ACK);
                            if is_synack && pre_close_ports.contains(&seg.header.destination_port) {
                                violations.push(format!(
                                    "[Endpoint stale SYN-ACK] managed={managed} mode={mode:?} num_syns={num_syns} rebind={rebind} reserved={reserved_mode}: \
                                     emitted stale SYN-ACK to pre-close port {} (conn={:?}, step={step})",
                                    seg.header.destination_port, pkt.connection
                                ));
                                break;
                            }
                        }

                        if let Some(l2) = l2 {
                            let mut ep2 = Endpoint::new(
                                EndpointConfig {
                                    max_connections: 16,
                                    max_listeners: 4,
                                    max_control_packets: 16,
                                    syn_cookies: mode,
                                    ..EndpointConfig::default()
                                },
                                [23; 32],
                                0,
                                |_| true,
                            )
                            .unwrap();
                            let mut prov2 = managed.then(|| SimpleManaged::new(srv_ip));
                            if let Some(p) = &prov2 {
                                ep2.enable_managed_paths(p.service.context()).unwrap();
                            }
                            if reserved_mode {
                                ep2.enable_output_reservations_with_capacity(8).unwrap();
                            }
                            let _ = l2;
                            let la = ep2.listen(srv_addr, 2).unwrap();
                            let reused_port = 43_000u16;
                            let syn_old = make_syn(reused_port, 1_000);
                            if let Some(p) = prov2.as_mut() {
                                ep2.input_with_path_provider(
                                    10,
                                    p.link,
                                    ip_c2s,
                                    0,
                                    Ipv4Options::default(),
                                    &syn_old,
                                    RxPacketMetadata::default(),
                                    0,
                                    p,
                                )
                                .unwrap();
                            } else {
                                ep2.input(10, ip_c2s, &syn_old).unwrap();
                            }
                            ep2.close_listener(la).unwrap();
                            let lb = ep2.listen(srv_addr, 2).unwrap();
                            let syn_new = make_syn(reused_port, 90_000);
                            if let Some(p) = prov2.as_mut() {
                                ep2.input_with_path_provider(
                                    20,
                                    p.link,
                                    ip_c2s,
                                    0,
                                    Ipv4Options::default(),
                                    &syn_new,
                                    RxPacketMetadata::default(),
                                    0,
                                    p,
                                )
                                .unwrap();
                            } else {
                                ep2.input(20, ip_c2s, &syn_new).unwrap();
                            }
                            let mut saw_fresh_synack = false;
                            let mut saw_stale_isn_ack = false;
                            let mut buf2 = [0u8; 256];
                            for step in 0..8u64 {
                                let pkt = if reserved_mode {
                                    let (polled, att) = if let Some(p) = prov2.as_mut() {
                                        ep2.poll_reserved_transmit_with_path_provider(
                                            30 + step,
                                            &mut buf2,
                                            8,
                                            p,
                                        )
                                        .unwrap()
                                    } else {
                                        ep2.poll_reserved_transmit(30 + step, &mut buf2, 8)
                                            .unwrap()
                                    };
                                    let Some(pkt) = polled.packet else { break };
                                    if let Some(a) = att {
                                        let _ = ep2.accept_transmit(30 + step, a).unwrap();
                                    }
                                    pkt
                                } else {
                                    let polled = ep2.poll_transmit(30 + step, &mut buf2, 8).unwrap();
                                    let Some(pkt) = polled.packet else { break };
                                    pkt
                                };
                                let seg = ntcp::wire::parse(pkt.ip, &buf2[..pkt.len]).unwrap();
                                if (seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK))
                                    == (ntcp::wire::SYN | ntcp::wire::ACK)
                                    && seg.header.destination_port == reused_port
                                {
                                    if seg.header.acknowledgment == 90_001 {
                                        saw_fresh_synack = true;
                                    } else if seg.header.acknowledgment == 1_001 {
                                        saw_stale_isn_ack = true;
                                    }
                                }
                            }
                            let _ = lb;
                            if saw_stale_isn_ack || !saw_fresh_synack {
                                violations.push(format!(
                                    "[Endpoint immediate 4-tuple reuse after close+rebind] managed={managed} mode={mode:?} reserved={reserved_mode}: \
                                     saw_fresh_synack={saw_fresh_synack} saw_stale_isn_ack={saw_stale_isn_ack}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    if !violations.is_empty() {
        violations.sort();
        violations.dedup();
        panic!(
            "Universal invariant `no_stale_synack_after_close_ok` (Endpoint) FAILED with {} distinct violations:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn model7_real_network_close_listener_no_stale_synack_conformance() {
    let srv_ip = Ipv4Addr::new(10, 90, 0, 2);
    let cli_ip = Ipv4Addr::new(10, 90, 0, 1);
    let listen_port = 8080u16;

    let make_syn_frame = |sport: u16, seq: u32| -> Vec<u8> {
        let ip = tcp_packet(
            IpAddr::V4(cli_ip),
            IpAddr::V4(srv_ip),
            sport,
            listen_port,
            seq,
            0,
            SYN,
            &[],
        );
        eth_frame(MAC_A, MAC_B, 0x0800, &ip)
    };

    let mut violations = Vec::new();
    for mode in [SynCookies::Off, SynCookies::Overflow, SynCookies::Always] {
        for backlog in [0usize, 1] {
            for tx_blocked in [false, true] {
                for num_syns in [1u16, 2, 3] {
                    for post_close_syn in [false, true] {
                        let mut cfg = base_config(IpAddr::V4(srv_ip));
                        cfg.tcp.syn_cookies = mode;
                        cfg.tcp.max_connections = 16;
                        cfg.tcp.max_listeners = 4;
                        cfg.tcp.max_control_packets = 16;
                        cfg.tcp.connection.timestamps = false;
                        cfg.link = Link::Ethernet {
                            local_mac: MAC_A,
                            next_hop: EthernetNextHop::Fixed(MAC_B),
                        };

                        let mut st = MockStation::build(PacketLayer::Ethernet, |w| {
                            Network::new(cfg, w, [31; 32], 0)
                        })
                        .unwrap();
                        let l1 = st.network.listen(listen_port, backlog).unwrap();

                        let mut now = 1_000u64;
                        let mut pre_ports = Vec::new();
                        if tx_blocked {
                            st.ctrl.set_blocked(true);
                            let p0 = 45_000u16;
                            pre_ports.push(p0);
                            st.deliver(&[make_syn_frame(p0, 10_000)]);
                            st.step(now);
                            now += MS;
                            for i in 1..num_syns {
                                let p = 45_000 + i;
                                pre_ports.push(p);
                                st.deliver(&[make_syn_frame(p, 10_000 + u32::from(i) * 1_000)]);
                            }
                            if num_syns > 1 {
                                st.step(now);
                                now += MS;
                            }
                        } else {
                            for i in 0..num_syns {
                                let p = 45_000 + i;
                                pre_ports.push(p);
                                st.deliver(&[make_syn_frame(p, 10_000 + u32::from(i) * 1_000)]);
                            }
                            let rx_only = WorkBudget::new(32, 0, 0, 0);
                            st.network.drive_step(now, rx_only);
                            now += MS;
                        }
                        let _ = st.sent();

                        st.network
                            .close_listener(l1)
                            .expect("Network::close_listener must succeed");

                        let post_port = 46_999u16;
                        if post_close_syn {
                            st.deliver(&[make_syn_frame(post_port, 99_000)]);
                        }

                        st.ctrl.set_blocked(false);
                        for step in 0..8u64 {
                            now += MS;
                            st.step(now);
                            for frame in st.sent() {
                                if ethertype(&frame) != 0x0800 {
                                    continue;
                                }
                                let ip = &frame[14..];
                                let flags = tcp_flags(ip);
                                let (_sp, dp) = tcp_ports(ip);
                                if (flags & (SYN | ACK)) == (SYN | ACK) {
                                    let kind = if pre_ports.contains(&dp) {
                                        "pre-close SYN"
                                    } else if post_close_syn && dp == post_port {
                                        "post-close SYN (no listener open!)"
                                    } else {
                                        "unexpected port"
                                    };
                                    violations.push(format!(
                                        "[Network stale SYN-ACK] mode={mode:?} backlog={backlog} tx_blocked={tx_blocked} num_syns={num_syns} post_close_syn={post_close_syn}: \
                                         emitted SYN-ACK for {kind} dst_port={dp} at step={step}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !violations.is_empty() {
        violations.sort();
        violations.dedup();
        panic!(
            "Universal invariant `no_stale_synack_after_close_ok` (Network) FAILED with {} distinct violations:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn shared_arp_neighbor_hold_lifecycle_conformance() {
    let local_ip = Ipv4Addr::new(10, 91, 0, 1);
    let silent_peer = Ipv4Addr::new(10, 91, 0, 50);
    let good_peer = Ipv4Addr::new(10, 91, 0, 60);
    let third_peer = Ipv4Addr::new(10, 91, 0, 70);
    let good_mac: [u8; 6] = [2, 0, 0, 0, 0, 0x60];
    let third_mac: [u8; 6] = [2, 0, 0, 0, 0, 0x70];

    let mut violations = Vec::new();

    // Case 1: Single-entry Shared ARP (entries=1) + stateless cookie listener close.
    {
        let shared = SharedNeighbors::new(
            MAC_A,
            SECOND,
            SharedNeighborLimits { members: 1, entries: 1, held: 8, replies: 4 },
        )
        .unwrap();
        let mut cfg = eth_arp_config(local_ip, MAC_A, None);
        cfg.tcp.syn_cookies = SynCookies::Always;
        cfg.tcp.max_listeners = 2;
        let mut st = MockStation::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_neighbors(cfg, w, [41; 32], 0, &shared)
        })
        .unwrap();

        let l1 = st.network.listen(8080, 4).unwrap();
        let syn_silent = eth_frame(
            MAC_A,
            MAC_B,
            0x0800,
            &tcp_packet(IpAddr::V4(silent_peer), IpAddr::V4(local_ip), 50_001, 8080, 100, 0, SYN, &[]),
        );
        st.deliver(&[syn_silent]);
        st.step(10 * MS);
        let sent1 = st.sent();
        assert!(
            arps(&sent1).iter().any(|(_, a)| a.target_ip == silent_peer),
            "expected ARP request for silent_peer"
        );

        st.network.close_listener(l1).unwrap();
        st.step(11 * MS);
        let _ = st.sent();

        let _l2 = st.network.listen(8080, 4).unwrap();
        let syn_good = eth_frame(
            MAC_A,
            good_mac,
            0x0800,
            &tcp_packet(IpAddr::V4(good_peer), IpAddr::V4(local_ip), 50_002, 8080, 200, 0, SYN, &[]),
        );
        st.deliver(&[syn_good]);
        st.step(12 * MS);
        let sent2 = st.sent();
        let nqf = st.network.stack_counters().drops.get(DropReason::NeighQueueFull);
        let asked_good = arps(&sent2).iter().any(|(_, a)| a.target_ip == good_peer);
        if nqf != 0 || !asked_good {
            violations.push(format!(
                "[Shared-ARP Case 1: listener close] entries=1: after close_listener abandoned silent_peer hold, \
                 good_peer hit NeighQueueFull={nqf} asked_good_arp={asked_good}"
            ));
        } else {
            st.deliver(&[arp_frame(MAC_A, &arp_reply(good_mac, good_peer, MAC_A, local_ip))]);
            st.step(13 * MS);
            let sent3 = st.sent();
            if eth_ipv4(&sent3).is_empty() {
                violations.push(
                    "[Shared-ARP Case 1: listener close] good_peer did not receive SYN-ACK after ARP reply".into(),
                );
            }
        }
    }

    // Case 2: Single-entry Shared ARP (entries=1) + active connection abort.
    {
        let shared = SharedNeighbors::new(
            MAC_A,
            SECOND,
            SharedNeighborLimits { members: 1, entries: 1, held: 8, replies: 4 },
        )
        .unwrap();
        let cfg = eth_arp_config(local_ip, MAC_A, None);
        let mut st = MockStation::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_neighbors(cfg, w, [42; 32], 0, &shared)
        })
        .unwrap();

        let c1 = st
            .network
            .connect(SocketAddr::new(IpAddr::V4(silent_peer), 80))
            .unwrap();
        st.step(10 * MS);
        let sent1 = st.sent();
        assert!(arps(&sent1).iter().any(|(_, a)| a.target_ip == silent_peer));

        st.network.abort(c1).unwrap();
        st.step(11 * MS);
        let _ = st.sent();

        let _c2 = st
            .network
            .connect(SocketAddr::new(IpAddr::V4(good_peer), 80))
            .unwrap();
        st.step(12 * MS);
        let sent2 = st.sent();
        let nqf = st.network.stack_counters().drops.get(DropReason::NeighQueueFull);
        let asked_good = arps(&sent2).iter().any(|(_, a)| a.target_ip == good_peer);
        if nqf != 0 || !asked_good {
            violations.push(format!(
                "[Shared-ARP Case 2: active abort] entries=1: after abort abandoned silent_peer hold, \
                 good_peer hit NeighQueueFull={nqf} asked_good_arp={asked_good}"
            ));
        } else {
            st.deliver(&[arp_frame(MAC_A, &arp_reply(good_mac, good_peer, MAC_A, local_ip))]);
            st.step(13 * MS);
            if eth_ipv4(&st.sent()).is_empty() {
                violations.push(
                    "[Shared-ARP Case 2: active abort] good_peer SYN was not sent after ARP reply".into(),
                );
            }
        }
    }

    // Case 3: Two-entry Shared ARP (entries=2) concurrent-wake + abandon lifecycle.
    {
        let shared = SharedNeighbors::new(
            MAC_A,
            SECOND,
            SharedNeighborLimits { members: 1, entries: 2, held: 8, replies: 4 },
        )
        .unwrap();
        let cfg = eth_arp_config(local_ip, MAC_A, None);
        let mut st = MockStation::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_neighbors(cfg, w, [43; 32], 0, &shared)
        })
        .unwrap();

        let _c_good = st
            .network
            .connect(SocketAddr::new(IpAddr::V4(good_peer), 80))
            .unwrap();
        let c_silent = st
            .network
            .connect(SocketAddr::new(IpAddr::V4(silent_peer), 80))
            .unwrap();
        st.step(10 * MS);
        let _ = st.sent();

        st.deliver(&[arp_frame(MAC_A, &arp_reply(good_mac, good_peer, MAC_A, local_ip))]);
        st.step(11 * MS);
        let sent_good = st.sent();
        assert!(
            !eth_ipv4(&sent_good).is_empty(),
            "good_peer SYN should transmit once resolved"
        );

        st.network.abort(c_silent).unwrap();
        st.step(12 * MS);
        let _ = st.sent();

        let _c_third = st
            .network
            .connect(SocketAddr::new(IpAddr::V4(third_peer), 80))
            .unwrap();
        st.step(13 * MS);
        let sent3 = st.sent();
        let nqf = st.network.stack_counters().drops.get(DropReason::NeighQueueFull);
        let asked_third = arps(&sent3).iter().any(|(_, a)| a.target_ip == third_peer);
        if nqf != 0 || !asked_third {
            violations.push(format!(
                "[Shared-ARP Case 3: concurrent-wake + abort] entries=2: after good_peer woke and silent_peer aborted, \
                 third_peer hit NeighQueueFull={nqf} asked_third_arp={asked_third}"
            ));
        } else {
            st.deliver(&[arp_frame(MAC_A, &arp_reply(third_mac, third_peer, MAC_A, local_ip))]);
            st.step(14 * MS);
            if eth_ipv4(&st.sent()).is_empty() {
                violations.push(
                    "[Shared-ARP Case 3: concurrent-wake + abort] third_peer SYN was not sent after ARP reply".into(),
                );
            }
        }
    }

    if !violations.is_empty() {
        panic!(
            "Universal invariant `shared_arp_neighbor_hold_reclaimed_immediately` FAILED with {} violations:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn model7_real_endpoint_conformance_unmanaged_and_managed() {
    use ntcp::{
        Endpoint, EndpointConfig, IpMetadata, Ipv4Options, PathFactoryRequest, PathProvider,
        PreparedFactory, PreparedPath, ReceiveIpCapability, RxPacketMetadata,
    };

    struct SimpleManaged {
        service: ntcp_host::path::PathService,
        link: ntcp_host::path::LinkId,
        source: ntcp_host::path::SourceId,
    }
    impl SimpleManaged {
        fn new(local: Ipv4Addr) -> Self {
            use ntcp_host::path::{
                ContextId, InterfaceKey, IpPrefix, Limits, NextHop, PathService, Route,
                ScopedAddress,
            };
            let mut service = PathService::new(
                ContextId::new(77),
                Limits { links: 2, sources: 2, source_owners: 2, routes: 2, paths: 8, clients: 16 },
                [77; 16],
            )
            .unwrap();
            let link = service.register_link(InterfaceKey(1), 1500).unwrap();
            let source = service
                .register_source(ScopedAddress::new(IpAddr::V4(local), None).unwrap(), link)
                .unwrap();
            service
                .add_route(Route {
                    destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                    source: None,
                    dscp: None,
                    link,
                    next_hop: NextHop::OnLink,
                    metric: 0,
                })
                .unwrap();
            Self { service, link, source }
        }
    }
    impl PathProvider for SimpleManaged {
        type Error = ntcp_host::path::Error;
        fn prepare(
            &mut self,
            req: PathFactoryRequest,
        ) -> core::result::Result<PreparedFactory, Self::Error> {
            let (client, snapshot) = self.service.acquire(ntcp_host::path::PathRequest {
                source: self.source,
                destination: ntcp_host::path::ScopedAddress::new(req.tuple.remote.ip(), req.zone)
                    .unwrap(),
                dscp: req.dscp,
            })?;
            Ok(PreparedFactory {
                path: PreparedPath { client, snapshot },
                receive: ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap(),
            })
        }
        fn commit(&mut self, _: PreparedPath, _: ntcp::ConnectionId) {}
        fn cancel(&mut self, p: PreparedPath) {
            let _ = self.service.release(p.client);
        }
        fn receive_capability(&self, ipv6: bool) -> Option<ReceiveIpCapability> {
            (!ipv6).then(|| ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap())
        }
    }

    let srv_ip = Ipv4Addr::new(10, 88, 0, 2);
    let cli_ip = Ipv4Addr::new(10, 88, 0, 1);
    let srv_addr = SocketAddr::new(IpAddr::V4(srv_ip), 8080);
    let ip_c2s = IpMetadata { source: IpAddr::V4(cli_ip), destination: IpAddr::V4(srv_ip) };
    let make_syn = |sport: u16, seq: u32| -> Vec<u8> {
        let mut buf = [0u8; 64];
        let n = ntcp::wire::encode(
            ip_c2s,
            ntcp::wire::Header {
                source_port: sport,
                destination_port: 8080,
                sequence: seq,
                acknowledgment: 0,
                flags: ntcp::wire::SYN,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &SYN_MSS_OPT,
            &[],
            &mut buf,
        )
        .unwrap();
        buf[..n].to_vec()
    };

    for managed in [false, true] {
        for with_child in [false, true] {
            let mut cfg = EndpointConfig {
                max_connections: 8,
                max_listeners: 4,
                max_control_packets: 16,
                syn_cookies: SynCookies::Always,
                ..EndpointConfig::default()
            };
            cfg.connection.timestamps = false;
            let mut ep = Endpoint::new(cfg, [9; 32], 0, |_| true).unwrap();
            let mut prov = managed.then(|| SimpleManaged::new(srv_ip));
            if let Some(p) = &prov {
                ep.enable_managed_paths(p.service.context()).unwrap();
            }
            ep.enable_output_reservations_with_capacity(4).unwrap();
            let l1 = ep.listen(srv_addr, 4).unwrap();

            if with_child {
                let syn0 = make_syn(41_000, 1_000);
                if let Some(p) = prov.as_mut() {
                    ep.input_with_path_provider(
                        10,
                        p.link,
                        ip_c2s,
                        0,
                        Ipv4Options::default(),
                        &syn0,
                        RxPacketMetadata::default(),
                        0,
                        p,
                    )
                    .unwrap();
                } else {
                    ep.input(10, ip_c2s, &syn0).unwrap();
                }
                let mut out = [0u8; 256];
                let (polled0, att0) = if let Some(p) = prov.as_mut() {
                    ep.poll_reserved_transmit_with_path_provider(10, &mut out, 8, p)
                        .unwrap()
                } else {
                    ep.poll_reserved_transmit(10, &mut out, 8).unwrap()
                };
                let sa0 = ntcp::wire::parse(
                    polled0.packet.unwrap().ip,
                    &out[..polled0.packet.unwrap().len],
                )
                .unwrap();
                assert!(ep.accept_transmit(10, att0.unwrap()).unwrap());
                let mut ack0 = [0u8; 64];
                let n = ntcp::wire::encode(
                    ip_c2s,
                    ntcp::wire::Header {
                        source_port: 41_000,
                        destination_port: 8080,
                        sequence: 1_001,
                        acknowledgment: sa0.header.sequence.wrapping_add(1),
                        flags: ntcp::wire::ACK,
                        ae: false,
                        window: 65535,
                        urgent_pointer: 0,
                    },
                    &[],
                    &[],
                    &mut ack0,
                )
                .unwrap();
                if let Some(p) = prov.as_mut() {
                    ep.input_with_path_provider(
                        20,
                        p.link,
                        ip_c2s,
                        0,
                        Ipv4Options::default(),
                        &ack0[..n],
                        RxPacketMetadata::default(),
                        0,
                        p,
                    )
                    .unwrap();
                } else {
                    ep.input(20, ip_c2s, &ack0[..n]).unwrap();
                }
            }

            let syn1 = make_syn(41_001, 10_000);
            if let Some(p) = prov.as_mut() {
                ep.input_with_path_provider(
                    30,
                    p.link,
                    ip_c2s,
                    0,
                    Ipv4Options::default(),
                    &syn1,
                    RxPacketMetadata::default(),
                    0,
                    p,
                )
                .unwrap();
            } else {
                ep.input(30, ip_c2s, &syn1).unwrap();
            }
            let mut out = [0u8; 256];
            let (polled1, att1) = if let Some(p) = prov.as_mut() {
                ep.poll_reserved_transmit_with_path_provider(30, &mut out, 8, p)
                    .unwrap()
            } else {
                ep.poll_reserved_transmit(30, &mut out, 8).unwrap()
            };
            assert!(polled1.packet.is_some() && polled1.packet.unwrap().connection.is_none());
            let att1 = att1.expect("reserved stateless SYN-ACK attempt");
            assert_eq!(ep.transmit_attempt_listener(att1), Some(l1));

            ep.close_listener(l1)
                .expect("close_listener must succeed even with reserved stateless SYN-ACK");

            assert!(
                ep.prepare_transmit_submission(40, att1).unwrap().is_none(),
                "P1 #17: closed listener's reserved stateless SYN-ACK must NOT pass prepare_transmit_submission (managed={managed} with_child={with_child})"
            );
            assert!(
                !ep.accept_transmit(40, att1).unwrap(),
                "P1 #17: closed listener's reserved stateless SYN-ACK must NOT commit via accept_transmit (managed={managed} with_child={with_child})"
            );

            let l2 = ep
                .listen(srv_addr, 4)
                .expect("immediate rebind on same address must succeed");
            let syn2 = make_syn(41_002, 20_000);
            if let Some(p) = prov.as_mut() {
                ep.input_with_path_provider(
                    50,
                    p.link,
                    ip_c2s,
                    0,
                    Ipv4Options::default(),
                    &syn2,
                    RxPacketMetadata::default(),
                    0,
                    p,
                )
                .unwrap();
            } else {
                ep.input(50, ip_c2s, &syn2).unwrap();
            }
            let (pkt2, att2) = loop {
                let (polled2, att2) = if let Some(p) = prov.as_mut() {
                    ep.poll_reserved_transmit_with_path_provider(50, &mut out, 8, p)
                        .unwrap()
                } else {
                    ep.poll_reserved_transmit(50, &mut out, 8).unwrap()
                };
                let pkt = polled2
                    .packet
                    .expect("fresh listener l2 SYN-ACK must reserve immediately");
                let att = att2.expect("fresh attempt");
                if pkt.connection.is_some() {
                    let rst = ntcp::wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
                    assert_eq!(rst.header.destination_port, 41_000);
                    assert_ne!(rst.header.flags & ntcp::wire::RST, 0);
                    assert_eq!(rst.header.flags & ntcp::wire::SYN, 0);
                    assert!(ep.accept_transmit(50, att).unwrap());
                    continue;
                }
                break (pkt, att);
            };
            assert_eq!(ep.transmit_attempt_listener(att2), Some(l2));
            let parsed2 = ntcp::wire::parse(pkt2.ip, &out[..pkt2.len]).unwrap();
            assert_eq!(parsed2.header.destination_port, 41_002);
            assert!(ep.prepare_transmit_submission(50, att1).unwrap().is_none());
            assert!(!ep.accept_transmit(50, att1).unwrap());
            let permit2 = ep
                .prepare_transmit_submission(50, att2)
                .unwrap()
                .expect("fresh att2 permit");
            permit2.submitted(ntcp::PhysicalReceipt {
                ip_packet_len: (20 + pkt2.len) as u32,
                dont_fragment: true,
            });
        }
    }
}
