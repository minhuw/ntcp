// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! L4 implementation-level `stateright` Replay-BFS verification over the real
//! `ntcp_socket::Owner` + `Endpoint` + `Host` + `PathService` under tight
//! path-cache saturation (`paths = 2`, `1` pinned administrative/UDP flow +
//! `1` passive accepted TCP child with pending inherited DSCP `8 -> 16` rebind).
//!
//! Covers all three address families (`Ipv4`, `Ipv4MappedIpv6`, `NativeIpv6`)
//! and independently checks:
//! - `no_stale_dscp_after_close` & `bounded_close_fin_progress` (Round-10 P2 #12)
//! - `bounded_shutdown_fin_progress` (Round-10 P2 #13)
//! - `no_stale_dscp_while_open` & `no_stale_dscp_after_shutdown_when_capacity_freed`

use super::*;
use crate::test_support::{MockIo, MockIoState, ipv4_packet, ipv6_packet};
use ntcp_io::ZeroCopyCapabilities;
use stateright::{Checker, Model, Property};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<MockIoState>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum AddressProfile {
    Ipv4,
    Ipv4MappedIpv6,
    NativeIpv6,
}

impl AddressProfile {
    fn is_ipv6(self) -> bool {
        matches!(self, Self::NativeIpv6)
    }

    fn listener_domain(self) -> i32 {
        match self {
            Self::Ipv4 => AF_INET,
            Self::Ipv4MappedIpv6 | Self::NativeIpv6 => AF_INET6,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum OwnerCloseDscpAction {
    WriteData,
    OpClose,
    OpShutdownWr,
    OpShutdownRdWr,
    ReleasePinnedPath,
    RetryPendingRebinds,
    PollEgress,
    AdvanceTimeToDeadline,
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

impl From<CloseReason> for ObsCloseReason {
    fn from(r: CloseReason) -> Self {
        match r {
            CloseReason::Normal => Self::Normal,
            CloseReason::Reset => Self::Reset,
            CloseReason::TimedOut => Self::TimedOut,
            CloseReason::Aborted => Self::Aborted,
            CloseReason::NetworkError => Self::NetworkError,
        }
    }
}

// Without the stack's `orphan_waits` and `orphan_asked`: they matter from the second deadline on, and a trace goes to one.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct OwnerCloseDscpSnapshot {
    profile: AddressProfile,
    pinned_active: bool,
    wrote_data: bool,
    op_closed: bool,
    read_shutdown: bool,
    write_shutdown: bool,
    had_pending_dscp_at_close: bool,
    pending_dscp_in_map: Option<u8>,
    bound_host_dscp: Option<u8>,
    socket_wire_tos: Option<u8>,
    socket_error: Option<i32>,
    conn_exists: bool,
    conn_state: Option<ObsState>,
    conn_close_reason: Option<ObsCloseReason>,
    conn_output_reserved: bool,
    conn_ready: bool,
    conn_has_deadline: bool,
    detached_contains_child: bool,
    egress_tx_has_child: bool,
    polls_since_shutdown: u8,
    polls_since_close: u8,
    polled_after_release: bool,
    time_advanced: bool,
    saw_data_dscp8: bool,
    saw_data_dscp16: bool,
    saw_fin_on_wire: bool,
    saw_fin_dscp8: bool,
    saw_fin_dscp16: bool,
    saw_open_stale_dscp8: bool,
    saw_post_close_stale_dscp8_with_cap: bool,
    saw_post_shutdown_stale_dscp8_with_cap: bool,
}

#[derive(Clone, Debug)]
struct OwnerCloseDscpReplayState {
    snapshot: OwnerCloseDscpSnapshot,
    trace: Vec<OwnerCloseDscpAction>,
}

impl PartialEq for OwnerCloseDscpReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for OwnerCloseDscpReplayState {}
impl std::hash::Hash for OwnerCloseDscpReplayState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

struct SaturatedOwnerEnv {
    srv: Owner,
    st: Wire,
    ipv6: bool,
    srv_ip: IpAddr,
    cli_ip: IpAddr,
    sport: u16,
    ch: u64,
    child_cid: ConnectionId,
    pinned_flow: Option<ntcp_host::UdpFlowId>,
    now: u64,
}

impl SaturatedOwnerEnv {
    fn new(profile: AddressProfile) -> Self {
        let ipv6 = profile.is_ipv6();
        let listener_domain = profile.listener_domain();
        let srv_ip: IpAddr = if ipv6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap();
        let cli_ip: IpAddr = if ipv6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap();
        let pinned_ip: IpAddr = if ipv6 { "2001:db8::a" } else { "192.0.2.10" }.parse().unwrap();
        let (lvl, opt) = if ipv6 { (IPPROTO_IPV6, IPV6_TCLASS) } else { (IPPROTO_IP, IP_TOS) };
        let bind_addr: SocketAddr = if listener_domain == AF_INET6 {
            "[::]:8080".parse().unwrap()
        } else {
            "0.0.0.0:8080".parse().unwrap()
        };

        let mut cfg = SocketConfig::new("external", srv_ip, 128 << 20);
        cfg.io.prefix = Some(if ipv6 { 64 } else { 24 });
        cfg.io.egress_capacity = 4;
        cfg.tcp.max_connections = 4;
        cfg.tcp.connection.timestamps = false;
        cfg.tcp.connection.delayed_ack_us = 0;
        cfg.tcp.connection.adaptive_ack = false;

        let st = Arc::new(Mutex::new(MockIoState {
            layer: Some(ntcp_io::PacketLayer::Ethernet),
            mtu: Some(1520),
            max_packet_len: Some(2048),
            zero_copy: Some(ZeroCopyCapabilities { max_payload_segments: 4, max_packet_len: 2048 }),
            zc_flatten_to_sent: false,
            ..Default::default()
        }));
        let io = MockIo(st.clone());
        let eth = crate::EthernetPacketIo {
            io: Box::new(io),
            local_mac: [2; 6],
            next_hop_mac: Some([4; 6]),
        };
        let mut tmp = Owner::external_backend(&cfg, eth).unwrap();
        let mut port = tmp.ports.pop().unwrap();
        port.ingress = None;
        let mut srv = Owner::with_ports(vec![port], [44; 32], cfg.tcp.clone()).unwrap();
        srv.test_now = Some(0);

        // Configure `PathService` with `paths = 2`: 1 slot pinned by an administrative/UDP
        // path client (`N - 1 = 1`), leaving exactly 1 slot for the passive accepted child.
        let (paths, limits) = ntcp_host::managed_limits(&cfg.tcp, 1, 1, 1, 1, 0).unwrap();
        let udp = ntcp_host::UdpLimits {
            flows: 2,
            receive_datagrams: 1,
            max_payload: 64,
            events: 1,
            evicted_signatures: 0,
            probe_receipts: 1,
        };
        let (mut paths, limits) = ntcp_host::managed_udp_limits(paths, limits, udp).unwrap();
        paths.paths = 2;
        paths.clients = 8;

        let mut host = ntcp_host::Host::new(
            ntcp_host::path::ContextId::new(109),
            paths,
            limits,
            srv.endpoint.caller_timebase(),
            [109; 16],
        )
        .unwrap();
        let receive = ntcp_host::ReceiveCapabilities {
            max_ip_packet: 1500,
            ipv4: if ipv6 {
                ntcp_host::Ipv4Receive::Disabled
            } else {
                ntcp_host::Ipv4Receive::Enabled { interpretation: true, source_routes: false }
            },
            ipv6: if ipv6 {
                ntcp_host::Ipv6Receive::Extensions
            } else {
                ntcp_host::Ipv6Receive::Disabled
            },
            gro: true,
        };
        let ingress = host
            .register_link(
                ntcp_host::path::InterfaceKey(1),
                1500,
                receive,
                ntcp_host::Forwarding::Forwarder(backend::FORWARDER),
            )
            .unwrap();
        srv.ports[0].ingress = Some(ingress);
        host.register_source(
            ntcp_host::path::ScopedAddress::new(srv_ip, None).unwrap(),
            ingress.link(),
        )
        .unwrap();
        host.add_route(ntcp_host::path::Route {
            destination: ntcp_host::path::IpPrefix::new(
                if ipv6 {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                },
                0,
            )
            .unwrap(),
            source: None,
            dscp: None,
            link: ingress.link(),
            next_hop: ntcp_host::path::NextHop::Forwarder(backend::FORWARDER),
            metric: 0,
        })
        .unwrap();
        host.attach(&mut srv.endpoint).unwrap();

        // Pin `N - 1 = 1` path slot directly in `PathService` via a connected Host UDP flow.
        // Closing this flow releases the path slot atomically without invoking `Owner` egress
        // or `retry_pending_dscp_rebinds`, allowing BFS to explore every ordering cleanly.
        let pinned_flow = host
            .udp_open(
                &srv.endpoint,
                SocketAddr::new(srv_ip, 50_000),
                Some(SocketAddr::new(pinned_ip, 9000)),
                ntcp_host::UdpOptions { dscp: 0, hop_limit: 64 },
            )
            .unwrap();

        srv.host = Some(host);
        srv.enable_egress(4, None).unwrap();

        // Open listener with initial wire DSCP 8 (`0x20`).
        let listener = srv
            .execute(0, Op::NewDomain(listener_domain, SOCK_NONBLOCK))
            .unwrap()
            .value as u64;
        srv.execute(listener, Op::Set(lvl, opt, 0x20)).unwrap();
        srv.execute(listener, Op::Bind(bind_addr)).unwrap();
        srv.execute(listener, Op::Listen(4)).unwrap();

        let sport = 48_100u16;
        let make_pkt = |seq: u32, ack: u32, flags: u8| -> Vec<u8> {
            let mut tcp = [0u8; 64];
            let opts = if flags & ntcp::wire::SYN != 0 { &[2, 4, 0x05, 0xa0][..] } else { &[] };
            let n = ntcp::wire::encode(
                ntcp::IpMetadata { source: cli_ip, destination: srv_ip },
                ntcp::wire::Header {
                    source_port: sport,
                    destination_port: 8080,
                    sequence: seq,
                    acknowledgment: ack,
                    flags,
                    ae: false,
                    window: 65535,
                    urgent_pointer: 0,
                },
                opts,
                &[],
                &mut tcp,
            )
            .unwrap();
            match (cli_ip, srv_ip) {
                (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_packet(s, d, 6, 0, 64, &tcp[..n]),
                (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_packet(s, d, 6, 0, true, 64, &tcp[..n]),
                _ => unreachable!(),
            }
        };

        // Passive SYN pins the last remaining path slot (slot 2 of 2) at DSCP 8.
        srv.input_ip_metadata(&make_pkt(100_000, 0, ntcp::wire::SYN), Default::default(), None);
        srv.service_egress().unwrap();
        let sa_frame = st.lock().unwrap().sent.pop_front().expect("stateful SYN-ACK");
        let sa_seg = if ipv6 {
            let p = ntcp_ip6::parse(&sa_frame[14..]).unwrap();
            assert_eq!(p.traffic_class >> 2, 8);
            ntcp::wire::parse(p.ip, p.payload).unwrap()
        } else {
            let len = u16::from_be_bytes([sa_frame[16], sa_frame[17]]) as usize;
            let p = ntcp_ip::parse(&sa_frame[14..14 + len], false).unwrap();
            assert_eq!(p.traffic_class >> 2, 8);
            ntcp::wire::parse(p.ip, p.payload).unwrap()
        };

        // Update listener DSCP `8 -> 16` (`0x20 -> 0x40`) during handshake while all path
        // slots are saturated, then complete 3rd-leg ACK so child has pending DSCP 16 rebind!
        srv.execute(listener, Op::Set(lvl, opt, 0x40)).unwrap();
        srv.input_ip_metadata(
            &make_pkt(100_001, sa_seg.header.sequence.wrapping_add(1), ntcp::wire::ACK),
            Default::default(),
            None,
        );
        srv.events();

        let ch = srv.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        srv.execute(ch, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        let Handle::Connection(child_cid) = srv.sockets[&ch].handle else {
            panic!("accepted socket must hold a connection")
        };
        assert_eq!(srv.pending_dscp_rebinds.get(&child_cid), Some(&0x40));
        assert_eq!(srv.endpoint.state(child_cid), Ok(State::Established));

        Self {
            srv,
            st,
            ipv6,
            srv_ip,
            cli_ip,
            sport,
            ch,
            child_cid,
            pinned_flow: Some(pinned_flow),
            now: 0,
        }
    }

    fn parse_peer_frame(&self, frame: &[u8]) -> Option<(u8, ntcp::wire::Header, usize)> {
        let (tc, tcp) = if self.ipv6 {
            let p = ntcp_ip6::parse(&frame[14..]).ok()?;
            (p.traffic_class, p.payload)
        } else {
            let len = u16::from_be_bytes([frame[16], frame[17]]) as usize;
            let p = ntcp_ip::parse(&frame[14..14 + len], false).ok()?;
            (p.traffic_class, p.payload)
        };
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: self.srv_ip, destination: self.cli_ip },
            tcp,
        )
        .ok()?;
        (seg.header.destination_port == self.sport).then_some((
            tc >> 2,
            seg.header,
            seg.payload.len(),
        ))
    }
}

type OwnerCloseShortestMap = Arc<
    Mutex<
        std::collections::BTreeMap<
            &'static str,
            (Vec<OwnerCloseDscpAction>, OwnerCloseDscpSnapshot),
        >,
    >,
>;

#[derive(Clone, Debug)]
struct RealOwnerCloseDscpBfsModel {
    shortest: OwnerCloseShortestMap,
}

impl RealOwnerCloseDscpBfsModel {
    fn new() -> Self {
        Self { shortest: Arc::new(Mutex::new(std::collections::BTreeMap::new())) }
    }

    fn record_shortest(&self, name: &'static str, state: &OwnerCloseDscpReplayState) {
        let mut map = self.shortest.lock().unwrap();
        let replace = map
            .get(name)
            .is_none_or(|(best, _)| state.trace.len() < best.len());
        if replace {
            map.insert(name, (state.trace.clone(), state.snapshot.clone()));
        }
    }
    fn replay(profile: AddressProfile, trace: &[OwnerCloseDscpAction]) -> OwnerCloseDscpSnapshot {
        let mut env = SaturatedOwnerEnv::new(profile);
        let mut wrote_data = false;
        let mut op_closed = false;
        let mut read_shutdown = false;
        let mut write_shutdown = false;
        let mut had_pending_dscp_at_close = false;
        let mut polls_since_shutdown = 0u8;
        let mut polls_since_close = 0u8;
        let mut polled_after_release = false;
        let mut time_advanced = false;

        let mut saw_data_dscp8 = false;
        let mut saw_data_dscp16 = false;
        let mut saw_fin_on_wire = false;
        let mut saw_fin_dscp8 = false;
        let mut saw_fin_dscp16 = false;
        let mut saw_open_stale_dscp8 = false;
        let mut saw_post_close_stale_dscp8_with_cap = false;
        let mut saw_post_shutdown_stale_dscp8_with_cap = false;

        for &action in trace {
            match action {
                OwnerCloseDscpAction::WriteData => {
                    env.srv.execute(env.ch, Op::Write(b"dscp-data".to_vec())).unwrap();
                    wrote_data = true;
                }
                OwnerCloseDscpAction::OpClose => {
                    had_pending_dscp_at_close =
                        env.srv.pending_dscp_rebinds.contains_key(&env.child_cid);
                    env.srv.execute(env.ch, Op::Close).unwrap();
                    op_closed = true;
                }
                OwnerCloseDscpAction::OpShutdownWr => {
                    env.srv.execute(env.ch, Op::Shutdown(SHUT_WR)).unwrap();
                    write_shutdown = true;
                }
                OwnerCloseDscpAction::OpShutdownRdWr => {
                    env.srv.execute(env.ch, Op::Shutdown(SHUT_RDWR)).unwrap();
                    read_shutdown = true;
                    write_shutdown = true;
                }
                OwnerCloseDscpAction::ReleasePinnedPath => {
                    let flow = env.pinned_flow.take().expect("pinned flow active");
                    env.srv.host.as_mut().unwrap().udp_close(flow).unwrap();
                }
                OwnerCloseDscpAction::RetryPendingRebinds => {
                    env.srv.retry_pending_dscp_rebinds();
                }
                OwnerCloseDscpAction::PollEgress => {
                    let alive_before_poll = !matches!(
                        env.srv.endpoint.state(env.child_cid),
                        Ok(State::Closed | State::TimeWait) | Err(_)
                    );
                    env.now += 1_000;
                    env.srv.test_now = Some(env.now);
                    env.srv.service_egress().unwrap();
                    env.srv.events();
                    env.srv.release_detached();
                    if let Some(host) = env.srv.host.as_mut() {
                        let _ = host.collect(&env.srv.endpoint);
                    }
                    if write_shutdown && !op_closed && alive_before_poll {
                        polls_since_shutdown = 1;
                    }
                    if op_closed && alive_before_poll {
                        polls_since_close = 1;
                    }
                    if env.pinned_flow.is_none() {
                        polled_after_release = true;
                    }
                    while let Some(frame) = env.st.lock().unwrap().sent.pop_front() {
                        if let Some((dscp, hdr, pay_len)) = env.parse_peer_frame(&frame) {
                            let is_fin = hdr.flags & ntcp::wire::FIN != 0;
                            let is_data = pay_len > 0;
                            if is_data {
                                if dscp == 8 {
                                    saw_data_dscp8 = true;
                                } else if dscp == 16 {
                                    saw_data_dscp16 = true;
                                }
                            }
                            if is_fin {
                                saw_fin_on_wire = true;
                                if dscp == 8 {
                                    saw_fin_dscp8 = true;
                                } else if dscp == 16 {
                                    saw_fin_dscp16 = true;
                                }
                            }
                            if (is_data || is_fin) && dscp != 16 {
                                if !op_closed && !write_shutdown {
                                    saw_open_stale_dscp8 = true;
                                }
                                if op_closed && had_pending_dscp_at_close && env.pinned_flow.is_none() {
                                    saw_post_close_stale_dscp8_with_cap = true;
                                }
                                if write_shutdown && !op_closed && env.pinned_flow.is_none() {
                                    saw_post_shutdown_stale_dscp8_with_cap = true;
                                }
                            }
                        }
                    }
                }
                OwnerCloseDscpAction::AdvanceTimeToDeadline => {
                    time_advanced = true;
                    let target = env
                        .srv
                        .endpoint
                        .next_deadline()
                        .map_or(env.now + 1_000_000, |d| d.max(env.now + 1));
                    env.now = target;
                    env.srv.test_now = Some(env.now);
                    env.srv.endpoint.on_timeout(env.now, BUDGET).unwrap();
                    env.srv.events();
                    env.srv.release_detached();
                    if let Some(host) = env.srv.host.as_mut() {
                        let _ = host.collect(&env.srv.endpoint);
                    }
                }
            }
        }

        let conn_exists = env.srv.endpoint.connection_exists(env.child_cid);
        let conn_state = env.srv.endpoint.state(env.child_cid).ok().map(ObsState::from);
        let conn_close_reason = env
            .srv
            .endpoint
            .stream_state(env.child_cid)
            .ok()
            .and_then(|s| s.close_reason())
            .map(ObsCloseReason::from);
        let bound_host_dscp = env
            .srv
            .host()
            .binding(env.child_cid)
            .ok()
            .map(|b| b.snapshot.key().dscp().value());
        let socket_wire_tos = env.srv.sockets.get(&env.ch).map(|s| s.wire_tos(env.srv.local));
        let socket_error = env.srv.sockets.get(&env.ch).map(|s| s.error);
        let conn_output_reserved = env.srv.endpoint.is_output_reserved(env.child_cid);
        let conn_ready = env.srv.endpoint.ready_connections().any(|c| c == env.child_cid);
        let conn_has_deadline = env.srv.endpoint.next_deadline().is_some();
        let detached_contains_child = env.srv.detached.contains(&env.child_cid)
            || env.srv.detached_waiting.contains(&env.child_cid);
        let egress_tx_has_child = env
            .srv
            .egress
            .as_ref()
            .is_some_and(|e| e.held_owners().any(|owner| owner == env.child_cid));

        OwnerCloseDscpSnapshot {
            profile,
            pinned_active: env.pinned_flow.is_some(),
            wrote_data,
            op_closed,
            read_shutdown,
            write_shutdown,
            had_pending_dscp_at_close,
            pending_dscp_in_map: env.srv.pending_dscp_rebinds.get(&env.child_cid).copied(),
            bound_host_dscp,
            socket_wire_tos,
            socket_error,
            conn_exists,
            conn_state,
            conn_close_reason,
            conn_output_reserved,
            conn_ready,
            conn_has_deadline,
            detached_contains_child,
            egress_tx_has_child,
            polls_since_shutdown,
            polls_since_close,
            polled_after_release,
            time_advanced,
            saw_data_dscp8,
            saw_data_dscp16,
            saw_fin_on_wire,
            saw_fin_dscp8,
            saw_fin_dscp16,
            saw_open_stale_dscp8,
            saw_post_close_stale_dscp8_with_cap,
            saw_post_shutdown_stale_dscp8_with_cap,
        }
    }
}

impl Model for RealOwnerCloseDscpBfsModel {
    type State = OwnerCloseDscpReplayState;
    type Action = OwnerCloseDscpAction;

    fn init_states(&self) -> Vec<Self::State> {
        [AddressProfile::Ipv4, AddressProfile::Ipv4MappedIpv6, AddressProfile::NativeIpv6]
            .into_iter()
            .map(|profile| {
                let trace = Vec::new();
                let snapshot = Self::replay(profile, &trace);
                OwnerCloseDscpReplayState { snapshot, trace }
            })
            .collect()
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        let conn_alive = s.conn_exists
            && !matches!(s.conn_state, Some(ObsState::Closed | ObsState::TimeWait) | None);
        if !s.op_closed && !s.write_shutdown && !s.wrote_data && conn_alive {
            actions.push(OwnerCloseDscpAction::WriteData);
        }
        if !s.op_closed {
            actions.push(OwnerCloseDscpAction::OpClose);
        }
        if !s.op_closed && !s.write_shutdown && conn_alive {
            actions.push(OwnerCloseDscpAction::OpShutdownWr);
        }
        if !s.op_closed && !(s.read_shutdown && s.write_shutdown) && conn_alive {
            actions.push(OwnerCloseDscpAction::OpShutdownRdWr);
        }
        if s.pinned_active {
            actions.push(OwnerCloseDscpAction::ReleasePinnedPath);
        }
        if s.pending_dscp_in_map.is_some() {
            actions.push(OwnerCloseDscpAction::RetryPendingRebinds);
        }
        if s.conn_exists
            && (s.conn_ready || s.egress_tx_has_child || s.pending_dscp_in_map.is_some())
            && (!s.pinned_active && !s.polled_after_release
                || s.polls_since_shutdown == 0 && s.polls_since_close == 0)
        {
            actions.push(OwnerCloseDscpAction::PollEgress);
        }
        if s.conn_exists && s.conn_has_deadline && !s.time_advanced {
            actions.push(OwnerCloseDscpAction::AdvanceTimeToDeadline);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = Self::replay(last_state.snapshot.profile, &trace);
        Some(OwnerCloseDscpReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            // Universal Invariant 1a (P2 #12): when a closing socket has pending DSCP 16 and
            // path capacity becomes available before/during close egress, queued data + FIN
            // MUST NOT silently regress to stale DSCP 8!
            Property::always("no_stale_dscp_after_close", |m: &Self, s: &Self::State| {
                let ok = !s.snapshot.saw_post_close_stale_dscp8_with_cap;
                if !ok {
                    m.record_shortest("no_stale_dscp_after_close", s);
                }
                ok
            }),
            // Universal Invariant 1b (bounded close FIN progress): after `Op::Close` succeeds
            // and egress is polled while alive, the connection MUST emit FIN and leave
            // `Established` within bounded progress (NEVER deadlock under sustained saturation!).
            Property::always("bounded_close_fin_progress", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let ok = if snap.op_closed && snap.polls_since_close >= 1 {
                    let timed_out_without_fin = snap.conn_state == Some(ObsState::Closed)
                        && snap.conn_close_reason == Some(ObsCloseReason::TimedOut)
                        && !snap.saw_fin_on_wire;
                    let hung_in_established_after_poll =
                        !snap.saw_fin_on_wire || snap.conn_state == Some(ObsState::Established);
                    !timed_out_without_fin && !hung_in_established_after_poll
                } else {
                    true
                };
                if !ok {
                    m.record_shortest("bounded_close_fin_progress", s);
                }
                ok
            }),
            // Universal Invariant 2 (P2 #13): after `Op::Shutdown(SHUT_WR)` or
            // `Op::Shutdown(SHUT_RDWR)` succeeds and egress is polled while alive, the
            // connection MUST emit FIN and leave `Established` within bounded progress
            // (NEVER hang in `Established` emitting 0 FINs until `ETIMEDOUT` under sustained
            // path saturation!).
            Property::always("bounded_shutdown_fin_progress", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let ok = if snap.write_shutdown && !snap.op_closed && snap.polls_since_shutdown >= 1
                {
                    let timed_out_without_fin = snap.conn_state == Some(ObsState::Closed)
                        && snap.conn_close_reason == Some(ObsCloseReason::TimedOut)
                        && !snap.saw_fin_on_wire;
                    let hung_in_established_after_poll =
                        !snap.saw_fin_on_wire || snap.conn_state == Some(ObsState::Established);
                    !timed_out_without_fin && !hung_in_established_after_poll
                } else {
                    true
                };
                if !ok {
                    m.record_shortest("bounded_shutdown_fin_progress", s);
                }
                ok
            }),
            // Explicit ETIMEDOUT companion check for P2 #13: after `Op::Shutdown(SHUT_WR|SHUT_RDWR)`
            // succeeds and egress was polled while alive, connection MUST NEVER hit `ETIMEDOUT`
            // (`CloseReason::TimedOut`) with 0 FINs!
            Property::always("shutdown_never_etimedout_with_zero_fins", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let ok = !(snap.write_shutdown
                    && !snap.op_closed
                    && snap.polls_since_shutdown >= 1
                    && snap.conn_state == Some(ObsState::Closed)
                    && snap.conn_close_reason == Some(ObsCloseReason::TimedOut)
                    && !snap.saw_fin_on_wire);
                if !ok {
                    m.record_shortest("shutdown_never_etimedout_with_zero_fins", s);
                }
                ok
            }),
            // Universal Invariant 3 (open-socket DSCP safety): while open, never leak stale DSCP 8.
            Property::always("no_stale_dscp_while_open", |m: &Self, s: &Self::State| {
                let ok = !s.snapshot.saw_open_stale_dscp8;
                if !ok {
                    m.record_shortest("no_stale_dscp_while_open", s);
                }
                ok
            }),
            // Universal Invariant 4 (post-shutdown DSCP convergence when capacity freed):
            Property::always(
                "no_stale_dscp_after_shutdown_when_capacity_freed",
                |m: &Self, s: &Self::State| {
                    let ok = !s.snapshot.saw_post_shutdown_stale_dscp8_with_cap;
                    if !ok {
                        m.record_shortest("no_stale_dscp_after_shutdown_when_capacity_freed", s);
                    }
                    ok
                },
            ),
            // Mandatory non-vacuity `sometimes` checks:
            Property::sometimes("reached_op_close_under_pending_dscp", |m: &Self, s: &Self::State| {
                let hit = s.snapshot.op_closed && s.snapshot.had_pending_dscp_at_close;
                if hit {
                    m.record_shortest("reached_op_close_under_pending_dscp", s);
                }
                hit
            }),
            Property::sometimes(
                "reached_op_shutdown_wr_under_sustained_saturation",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.write_shutdown
                        && !s.snapshot.read_shutdown
                        && !s.snapshot.op_closed
                        && s.snapshot.pinned_active
                        && s.snapshot.polls_since_shutdown >= 1;
                    if hit {
                        m.record_shortest("reached_op_shutdown_wr_under_sustained_saturation", s);
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_op_shutdown_rdwr_under_sustained_saturation",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.write_shutdown
                        && s.snapshot.read_shutdown
                        && !s.snapshot.op_closed
                        && s.snapshot.pinned_active
                        && s.snapshot.polls_since_shutdown >= 1;
                    if hit {
                        m.record_shortest("reached_op_shutdown_rdwr_under_sustained_saturation", s);
                    }
                    hit
                },
            ),
            Property::sometimes("reached_path_release_recovery_ipv4", |m: &Self, s: &Self::State| {
                let hit = s.snapshot.profile == AddressProfile::Ipv4
                    && !s.snapshot.pinned_active
                    && s.snapshot.bound_host_dscp == Some(16)
                    && (s.snapshot.saw_data_dscp16 || s.snapshot.saw_fin_dscp16);
                if hit {
                    m.record_shortest("reached_path_release_recovery_ipv4", s);
                }
                hit
            }),
            Property::sometimes("reached_path_release_recovery_mapped_v4", |m: &Self, s: &Self::State| {
                let hit = s.snapshot.profile == AddressProfile::Ipv4MappedIpv6
                    && !s.snapshot.pinned_active
                    && s.snapshot.bound_host_dscp == Some(16)
                    && (s.snapshot.saw_data_dscp16 || s.snapshot.saw_fin_dscp16);
                if hit {
                    m.record_shortest("reached_path_release_recovery_mapped_v4", s);
                }
                hit
            }),
            Property::sometimes("reached_path_release_recovery_ipv6", |m: &Self, s: &Self::State| {
                let hit = s.snapshot.profile == AddressProfile::NativeIpv6
                    && !s.snapshot.pinned_active
                    && s.snapshot.bound_host_dscp == Some(16)
                    && (s.snapshot.saw_data_dscp16 || s.snapshot.saw_fin_dscp16);
                if hit {
                    m.record_shortest("reached_path_release_recovery_ipv6", s);
                }
                hit
            }),
        ]
    }
}

#[test]
fn l4_real_owner_close_shutdown_dscp_bfs() {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2);
    let model = RealOwnerCloseDscpBfsModel::new();
    let shortest = model.shortest.clone();
    let checker = model.checker().threads(threads).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS 2: RealOwnerCloseDscpBfsModel] explored {unique_states} unique canonical states across IPv4 / IPv4-mapped IPv6 / native IPv6"
    );

    let best = shortest.lock().unwrap();
    let mut failures = Vec::new();
    for name in [
        "no_stale_dscp_after_close",
        "bounded_close_fin_progress",
        "bounded_shutdown_fin_progress",
        "shutdown_never_etimedout_with_zero_fins",
        "no_stale_dscp_while_open",
        "no_stale_dscp_after_shutdown_when_capacity_freed",
    ] {
        if let Some(path) = checker.discovery(name) {
            let (actions, snap) = best
                .get(name)
                .cloned()
                .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
            failures.push(format!(
                "VIOLATED always `{name}` (profile={:?}, min_len={}): actions={actions:?}\n  final_snapshot={snap:?}",
                snap.profile,
                actions.len(),
            ));
        }
    }
    for name in [
        "reached_op_close_under_pending_dscp",
        "reached_op_shutdown_wr_under_sustained_saturation",
        "reached_op_shutdown_rdwr_under_sustained_saturation",
        "reached_path_release_recovery_ipv4",
        "reached_path_release_recovery_mapped_v4",
        "reached_path_release_recovery_ipv6",
    ] {
        match checker.discovery(name) {
            Some(path) => {
                let (actions, snap) = best
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
                eprintln!(
                    "  sometimes `{name}` REACHED (profile={:?}, min_len={}): {actions:?}",
                    snap.profile,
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
        "L4 BFS 2 (`RealOwnerCloseDscpBfsModel`, {unique_states} unique states) found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
