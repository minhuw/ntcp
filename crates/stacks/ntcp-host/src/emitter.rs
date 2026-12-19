//! Host datagram emitter for unfragmented and source-fragmented UDP/ICMP datagrams.

use core::net::{IpAddr, Ipv6Addr};

use ntcp::{EncodedIpv4Options, Instant, IpMetadata};
use ntcp_path::{PathSnapshot, PathStatus};

use crate::ident::{IdentifierBackpressure, IdentifierLimits};
use crate::ledger::Evidence;
use crate::{BackendOutcome, Error, Host, UdpEgress};

/// RFC 1122 §3.3.3 default IPv4 peer reassembly capacity (EMTU_R = 576).
pub const IPV4_PEER_REASSEMBLY: u32 = 576;
/// RFC 8200 §5 minimum IPv6 peer reassembly capacity (1500 octets).
pub const IPV6_PEER_REASSEMBLY: u32 = 1500;

/// Configuration of the datagram emitter.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DatagramLimits {
    pub max_fragments: usize,
    pub identifiers: IdentifierLimits,
    pub connectionless: ConnectionlessSizing,
    pub peer_reassembly_ipv4: Option<u32>,
    pub peer_reassembly_ipv6: Option<u32>,
    pub adjunct: crate::AdjunctLimits,
}

/// Initial effective PMTU used to size fragments for connectionless senders (RFC 4821 §7.2).
//= https://www.rfc-editor.org/rfc/rfc4821#section-10.3
//= reason=The Host has a separate Host-wide control for the connectionless initial eff_pmtu, DatagramLimits::connectionless (ConnectionlessSizing, crates/stacks/ntcp-host/src/emitter.rs), distinct from TCP's PLPMTUD configuration: by default RFC 4821 section 7.2's suggested 1024 octets for IPv4 and the 1280-octet IPv6 minimum link MTU, validated when the Host is created. Until the Echo adjunct confirms a larger size, Host UDP Fragment mode and Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) cut fragments to min(shared ordinary budget, initial value), even below a 1500 first hop, and the initial value is never written into shared state or lowers another client's budget. Host tests assert the 1024/1280 effective size and fragments within it under a 1500 budget; the integration/rfc_host fragment case captures 1020-octet IPv4 and 1280-octet IPv6 reply fragments before any probe.
//# Since connectionless protocols might not keep enough state to effectively diagnose MTU black holes, it would be more robust to err on the side of using too small of an initial MTU (e.g., 1 kByte or less) prior to probing a path to measure the MTU. For this reason, implementations that use IP fragmentation SHOULD use an initial eff_pmtu, which is selected as described in Section 7.2, except using a separate global control for the default initial eff_mtu for connectionless protocols.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionlessSizing {
    pub ipv4: u32,
    pub ipv6: u32,
}

impl Default for ConnectionlessSizing {
    fn default() -> Self {
        Self { ipv4: 1024, ipv6: 1280 }
    }
}

impl DatagramLimits {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let ConnectionlessSizing { ipv4, ipv6 } = self.connectionless;
        let ok = |c: Option<u32>, lo, hi| c.is_none_or(|c| (lo..=hi).contains(&c));
        if !(68..=65535).contains(&ipv4)
            || !(1280..=65575).contains(&ipv6)
            || !ok(self.peer_reassembly_ipv4, IPV4_PEER_REASSEMBLY, 65535)
            || !ok(self.peer_reassembly_ipv6, IPV6_PEER_REASSEMBLY, 65575)
        {
            return Err(Error::Capacity);
        }
        self.adjunct.validate()
    }
}

/// How a UDP datagram larger than the unfragmented limit is handled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpSendMode {
    Fragment,
    Refuse,
    Probe,
}

/// Mode and optional application-stated peer reassembly capability (complete IP octets).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpSend {
    pub mode: UdpSendMode,
    pub peer_capability: Option<u32>,
}

impl Default for UdpSend {
    fn default() -> Self {
        Self { mode: UdpSendMode::Refuse, peer_capability: None }
    }
}

/// What a UDP flow may send to one destination under `send`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpDatagramLimits {
    pub path: crate::UdpPathLimits,
    pub send: UdpSend,
    pub unfragmented_payload: usize,
    pub effective_size: u32,
    pub(crate) fragment_scratch: u32,
    pub(crate) fragment_min_payload: usize,
    pub(crate) fragment_max_payload: usize,
    pub effective_payload: usize,
    pub fragmentable_payload: usize,
    pub max_payload: usize,
    pub guarantee: u32,
    pub guarantee_stated: bool,
    pub probe: crate::UdpProbeBounds,
}

impl UdpDatagramLimits {
    /// Whether `udp_send_datagram` source-fragments a payload of this length.
    pub fn fragments(&self, payload_len: usize) -> bool {
        self.send.mode == UdpSendMode::Fragment
            && payload_len > self.effective_payload
            && payload_len <= self.fragmentable_payload
    }

    /// Required `packet` buffer length for `udp_send_datagram`.
    pub fn buffer_len(&self, payload_len: usize) -> usize {
        let transport = ntcp_ip::UDP_HEADER + payload_len;
        let may_fragment = self.send.mode == UdpSendMode::Fragment
            && payload_len > self.fragment_min_payload
            && payload_len <= self.fragment_max_payload;
        if may_fragment {
            self.fragment_scratch.max(self.effective_size) as usize + transport
        } else {
            self.path.header_len + transport
        }
    }
}

/// Record of a Probe-mode submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeRecord {
    pub definite: bool,
    pub flow_generation: u64,
    pub path: ntcp_path::PathId,
    pub version: u64,
    pub negative_revision: u64,
    pub size: u32,
    pub above: Option<u32>,
    pub submitted_at: Instant,
    pub receipt: Option<crate::ProbeReceipt>,
}

/// Outcome of a datagram transaction that submitted at least one packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatagramReport {
    pub ip_len: usize,
    pub fragments: usize,
    pub submitted: usize,
    pub possibly_submitted: usize,
    pub terminal: Option<BackendOutcome>,
    pub identification: Option<u32>,
    pub probe: Option<ProbeRecord>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramError {
    TooBig { max_payload: usize },
    PeerLimit { max_payload: usize, guarantee: u32 },
    Backpressure(IdentifierBackpressure),
    DiscoveryDisabled,
    ReceiptsExhausted,
    RetrySuppressed { size: u32, until: Instant },
    NotSubmitted(BackendOutcome),
    Host(Error),
}
impl From<Error> for DatagramError {
    fn from(error: Error) -> Self {
        Self::Host(error)
    }
}

/// Parameters of a connected TCP GSO aggregate offered for single-pass emission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpGsoDescriptor {
    pub owner: ntcp::ConnectionId,
    pub header: ntcp::IpHeader,
    pub aggregate_tcp_len: usize,
    pub tcp_header_len: usize,
    pub segment_payload_len: usize,
}

/// Validated egress grant produced by [`Host::encapsulate_connected_tcp_gso`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectedGsoGrant {
    pub segment_ip_len: u32,
    pub ip_header_len: usize,
    pub receipt: ntcp::PhysicalReceipt,
}

/// Write the outer IP header of an unfragmentable TCP GSO/TSO aggregate into `space` in one pass.
#[inline]
pub fn write_tcp_gso_ip_header(
    space: &mut [u8],
    header: ntcp::IpHeader,
    tcp_total_len: usize,
) -> Result<usize, Error> {
    if tcp_total_len == 0 || (header.hop_limit == 0 && header.ip.source.is_ipv4()) || header.dscp > 63 || header.ecn > 3 {
        return Err(ntcp_ip::Error::Invalid.into());
    }
    match (header.ip.source, header.ip.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total = tcp_total_len
                .checked_add(ntcp_ip::IPV4_HEADER)
                .and_then(|len| u16::try_from(len).ok())
                .ok_or(ntcp_ip::Error::Length)?;
            let out = space.get_mut(..ntcp_ip::IPV4_HEADER).ok_or(ntcp_ip::Error::Length)?;
            out[0] = 0x45;
            out[1] = (header.dscp << 2) | header.ecn;
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[4..8].copy_from_slice(&[0, 0, 0x40, 0]);
            out[8] = header.hop_limit;
            out[9] = ntcp_ip::PROTOCOL_TCP;
            out[10..12].fill(0);
            out[12..16].copy_from_slice(&source.octets());
            out[16..20].copy_from_slice(&destination.octets());
            Ok(ntcp_ip::IPV4_HEADER)
        }
        (IpAddr::V6(_), IpAddr::V6(_)) => {
            Ok(ntcp_ip6::write_plain_tcp_header(space, header, tcp_total_len)?)
        }
        _ => Err(ntcp_ip::Error::Version.into()),
    }
}

/// Encode the outer IP header and zero-checksum TCP aggregate header into `buf[link_header..]` in one pass.
#[inline]
pub fn encode_tcp_gso_header(
    buf: &mut [u8],
    link_header: usize,
    view: &ntcp::TransmitGroupView<'_>,
) -> Result<usize, Error> {
    if !view.packet.ipv4_options.is_empty() {
        return Err(Error::Unsupported);
    }
    let ip_len = header_len(view.packet.ip.source.is_ipv4());
    let tcp_offset = link_header.checked_add(ip_len).ok_or(Error::Capacity)?;
    let tcp_space = buf.get_mut(tcp_offset..).ok_or(Error::Capacity)?;
    let tcp_len = ntcp::wire::encode_header_zero_checksum(
        view.packet.ip,
        view.header,
        view.options,
        tcp_space,
    )
    .map_err(|_| Error::Unsupported)?;
    if tcp_len.checked_add(view.payload_len) != Some(view.packet.len) {
        return Err(Error::Obsolete);
    }
    let ip_header = ntcp::IpHeader {
        ip: view.packet.ip,
        hop_limit: view.packet.hop_limit,
        dscp: view.packet.dscp,
        ecn: view.packet.ecn,
        flow_label: view.packet.flow_label,
    };
    let written_ip =
        write_tcp_gso_ip_header(&mut buf[link_header..tcp_offset], ip_header, view.packet.len)?;
    debug_assert_eq!(written_ip, ip_len);
    Ok(written_ip + tcp_len)
}

#[inline]
pub(crate) fn header_len(ipv4: bool) -> usize {
    if ipv4 { ntcp_ip::IPV4_HEADER } else { ntcp_ip6::IPV6_HEADER }
}

pub(crate) fn family_max(ipv4: bool) -> usize {
    if ipv4 { 65535 } else { 65535 + 40 }
}

#[derive(Clone, Copy)]
pub(crate) struct Plan {
    pub ip: IpMetadata,
    pub protocol: u8,
    pub dscp: u8,
    pub hop_limit: u8,
    pub flow_label: u32,
    pub data_len: usize,
    pub fragment_size: Option<usize>,
    pub snapshot: PathSnapshot,
    pub client: Option<ntcp_path::ClientId>,
    pub options: Option<EncodedIpv4Options>,
}

impl Plan {
    fn source_routed(&self) -> bool {
        self.options.is_some_and(|o| crate::ingress::source_routed(o.as_bytes()))
    }
}

enum Cutter<'a> {
    V4(ntcp_ip::Fragmenter),
    V6(ntcp_ip6::Fragmenter<'a>),
}
impl Cutter<'_> {
    fn len(&self, offset: usize, limit: usize) -> Result<usize, Error> {
        Ok(match self {
            Self::V4(f) => f.fragment_len(offset, limit)?,
            Self::V6(f) => f.fragment_len(offset, limit)?,
        })
    }
    fn header(&self, offset: usize) -> usize {
        match self {
            Self::V4(f) => f.header_len(offset),
            Self::V6(f) => f.header_len(),
        }
    }
    fn encode(&self, packet: &mut [u8], offset: usize, data: &[u8]) -> Result<usize, Error> {
        Ok(match self {
            Self::V4(f) => f.encode(packet, offset, data)?,
            Self::V6(f) => f.encode(packet, offset, data)?,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn cutter<'a>(
    ip: IpMetadata,
    options: Option<&EncodedIpv4Options>,
    segments: &'a [Ipv6Addr],
    protocol: u8,
    dscp: u8,
    hop_limit: u8,
    flow_label: u32,
    identification: u32,
    data_len: usize,
) -> Result<Cutter<'a>, Error> {
    if ip.source.is_ipv4() {
        let header = ntcp_ip::Header { ip, hop_limit, dscp, ecn: 0, ipv4_options: Default::default() };
        let id = identification as u16;
        Ok(Cutter::V4(match options {
            Some(opts) => ntcp_ip::Fragmenter::with_options(header, opts, protocol, id, data_len)?,
            None => ntcp_ip::Fragmenter::new(header, protocol, id, data_len, 0)?,
        }))
    } else if options.is_some() {
        Err(Error::Unsupported)
    } else {
        let header = ntcp_ip6::Header { ip, hop_limit, dscp, ecn: 0, flow_label };
        Ok(Cutter::V6(ntcp_ip6::Fragmenter::routed(header, segments, protocol, identification, data_len)?))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Piece {
    pub offset: usize,
    pub more: bool,
    pub header_len: usize,
    pub packet_len: usize,
}

impl Host {
    fn plan_pieces(
        &self,
        cutter: &Cutter,
        data_len: usize,
        size: usize,
        mut each: impl FnMut(usize, Piece),
    ) -> Result<usize, Error> {
        let (mut offset, mut index) = (0, 0);
        while offset < data_len {
            let len = cutter.len(offset, size)?;
            if index == self.datagram_limits.max_fragments {
                return Err(Error::Capacity);
            }
            let header_len = cutter.header(offset);
            each(index, Piece { offset, more: offset + len < data_len, header_len, packet_len: header_len + len });
            offset += len;
            index += 1;
        }
        Ok(index)
    }

    pub(crate) fn fragment_count(
        &self,
        ip: IpMetadata,
        options: Option<&EncodedIpv4Options>,
        segments: &[Ipv6Addr],
        data_len: usize,
        size: usize,
    ) -> Result<usize, Error> {
        self.plan_pieces(&cutter(ip, options, segments, 17, 0, 1, 0, 0, data_len)?, data_len, size, |_, _| ())
    }

    fn plan_header(&self, plan: &Plan) -> Result<(usize, &[Ipv6Addr]), Error> {
        let header = self.header_plan(plan.snapshot.key())?;
        Ok((header.len + plan.options.map_or(0, |o| o.as_bytes().len()), header.segments))
    }

    fn plan_cutter(&self, plan: &Plan, identification: u32) -> Result<Cutter<'_>, Error> {
        cutter(
            plan.ip,
            plan.options.as_ref(),
            self.plan_header(plan)?.1,
            plan.protocol,
            plan.dscp,
            plan.hop_limit,
            plan.flow_label,
            identification,
            plan.data_len,
        )
    }

    fn still_valid(&self, plan: &Plan) -> bool {
        plan.client.is_none_or(|c| {
            self.paths.snapshot(c).is_ok_and(|s| {
                s.status() == PathStatus::Valid
                    && s.path() == plan.snapshot.path()
                    && s.key() == plan.snapshot.key()
            })
        })
    }

    fn record_outcome(&mut self, now: Instant, ticket: Option<u64>, outcome: BackendOutcome, report: &mut DatagramReport) {
        match outcome {
            BackendOutcome::Submitted => {
                if let Some(t) = ticket { self.ledger.seal(t, now, false); }
                report.submitted += 1;
            }
            BackendOutcome::Unknown => {
                if let Some(t) = ticket { self.ledger.seal(t, now, true); }
                report.possibly_submitted += 1;
                report.terminal = Some(outcome);
            }
            _ => report.terminal = Some(outcome),
        }
    }

    /// Send `plan`'s datagram.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-4
    //= reason=Host fragmentation mimics IPv6 and happens only in the host: Host UDP datagrams in Fragment mode and the Host's Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) leave through one datagram emitter (Host::transmit, crates/stacks/ntcp-host/src/emitter.rs) that cuts an IPv4 datagram larger than the connectionless effective size with ntcp_ip::Fragmenter, which sets DF on every fragment, just as it cuts IPv6 (every fragment repeats the unfragmentable part, the base header and on an owner-configured Segment Routing route its Segment Routing Header, before the Fragment header, and the first fragment holds the complete upper-layer header); the atomic IPv4 encoder (encode_present) sets DF on every unfragmented packet, and TCP never enters source fragmentation. Host tests assert DF on every IPv4 fragment and packet of a fragmented send, the tun_echo IPv4 path asserts DF on TCP packets and PLPMTUD probes, and the integration/rfc_host fragment, fragment-ptb and adjunct-silence cases check DF on every captured IPv4 fragment and probe. User disposition of the SHOULD (recorded): an application that sets IP_MTU_DISCOVER=IP_PMTUDISC_DONT on a native socket gets its ordinary IPv4 TCP output without DF, an application-requested exception; every such packet carries an Identification leased from the Host allocator for its (source, destination, TCP) tuple, the RFC 6864 ceiling holds the packet instead of reusing a value, its PLPMTUD probes keep DF and TCP is never source-fragmented (ntcp-socket tests managed_dont_leases_identifiers_keeps_df_on_probes_and_holds_at_the_ceiling and dont_packets_are_identified_from_startup). User disposition for administratively flagged routes (recorded decision B): on an IPv4 route or path whose owner disabled discovery (RFC 1191 section 6.6, which RFC 4821 does not update) every packet of TCP, Host::udp_send, Host::udp_send_datagram and Echo replies, Host source fragments included, leaves DF clear with a leased Identification and a recomputed header checksum under the RFC 1122 section 3.3.3 sending limit, and no probe is sent there; fragments on enabled routes keep DF (ntcp-host tests disabled_ipv4_route_clears_df_on_udp_datagrams_and_source_fragments, disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments and disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams).
    //# All hosts SHOULD use IPv4 fragmentation in a mode that mimics IPv6 functionality. All fragmentation SHOULD be done on the host, and all IPv4 packets, including fragments, SHOULD have the DF bit set such that they will not be fragmented (again) in the network. See Section 8.
    //= https://www.rfc-editor.org/rfc/rfc791#section-2.3
    //# An internet datagram can be marked "don't fragment." Any internet
    //# datagram so marked is not to be internet fragmented under any
    //# circumstances.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn transmit(
        &mut self,
        now: Instant,
        plan: Plan,
        packet: &mut [u8],
        mut evidence: impl FnMut(Piece, &[u8]) -> Option<Evidence>,
        owner: Option<crate::Owner>,
        endpoint: Option<&ntcp::Endpoint>,
        mut submit: impl FnMut(UdpEgress, &[u8]) -> BackendOutcome,
    ) -> Result<DatagramReport, DatagramError> {
        let header = self.plan_header(&plan)?.0;
        let egress = UdpEgress {
            link: plan.snapshot.key().link(),
            next_hop: plan.snapshot.key().next_hop(),
            link_layer: None,
        };
        let Some(size) = plan.fragment_size else {
            let len = header + plan.data_len;
            if packet.len() < len {
                return Err(Error::Capacity.into());
            }
            let piece = Piece { offset: 0, more: false, header_len: header, packet_len: len };
            let ticket = match (owner, evidence(piece, &packet[..len])) {
                (Some(owner), Some(e)) => Some(self.reserve_fragments(endpoint, owner, &[e])?),
                _ => None,
            };
            let identification = if plan.snapshot.clears_dont_fragment() {
                match self.lease_df_clear(now, &mut packet[..len]) {
                    Ok(id) => Some(u32::from(id)),
                    Err(bp) => {
                        if let Some(t) = ticket { self.ledger.cancel(t); }
                        return Err(DatagramError::Backpressure(bp));
                    }
                }
            } else {
                None
            };
            self.now = self.now.max(now);
            let outcome = submit(egress, &packet[..len]);
            let mut report = DatagramReport {
                ip_len: len, fragments: 1, submitted: 0, possibly_submitted: 0,
                terminal: None, identification, probe: None,
            };
            self.record_outcome(now, ticket, outcome, &mut report);
            if report.submitted + report.possibly_submitted == 0 {
                if let Some(t) = ticket { self.ledger.cancel(t); }
                return Err(DatagramError::NotSubmitted(outcome));
            }
            return Ok(report);
        };
        if size > packet.len() {
            return Err(Error::Capacity.into());
        }
        let count = self.plan_pieces(&self.plan_cutter(&plan, 0)?, plan.data_len, size, |_, _| ())?;
        if packet.len() < size + plan.data_len {
            return Err(Error::Capacity.into());
        }
        let identification = self
            .identifiers
            .issue(now, plan.ip.source, plan.ip.destination, plan.protocol, self.entropy.as_mut())
            .map_err(DatagramError::Backpressure)?;
        let (scratch, data) = packet.split_at_mut(size);
        let data = &data[..plan.data_len];
        let mut tickets = alloc::vec::Vec::new();
        if let Some(owner) = owner {
            let mut records = alloc::vec::Vec::new();
            records.try_reserve_exact(count).map_err(|_| Error::Allocation)?;
            tickets.try_reserve_exact(count).map_err(|_| Error::Allocation)?;
            let mut failed = false;
            let cutter = self.plan_cutter(&plan, identification)?;
            self.plan_pieces(&cutter, plan.data_len, size, |_, piece| {
                let len = piece.packet_len - piece.header_len;
                match evidence(piece, &data[piece.offset..piece.offset + len]) {
                    Some(e) => records.push(e),
                    None => failed = true,
                }
            })?;
            if failed {
                return Err(Error::Obsolete.into());
            }
            for e in &records {
                match self.reserve_fragments(endpoint, owner, core::slice::from_ref(e)) {
                    Ok(t) => tickets.push(t),
                    Err(err) => {
                        for t in tickets { self.ledger.cancel(t); }
                        return Err(err.into());
                    }
                }
            }
        }
        self.now = self.now.max(now);
        let mut report = DatagramReport {
            ip_len: header + plan.data_len,
            fragments: count,
            submitted: 0,
            possibly_submitted: 0,
            terminal: None,
            identification: Some(identification),
            probe: None,
        };
        let (mut offset, mut index) = (0, 0);
        while offset < plan.data_len {
            let (len, outcome) = if index != 0 && !self.still_valid(&plan) {
                (0, BackendOutcome::NotSubmitted)
            } else {
                let cutter = self.plan_cutter(&plan, identification).map_err(DatagramError::Host)?;
                let len = cutter.len(offset, size).map_err(DatagramError::Host)?;
                let packet_len = cutter
                    .encode(scratch, offset, &data[offset..offset + len])
                    .map_err(DatagramError::Host)?;
                if plan.snapshot.clears_dont_fragment() {
                    clear_dont_fragment(&mut scratch[..packet_len]);
                }
                (len, submit(egress, &scratch[..packet_len]))
            };
            self.record_outcome(now, tickets.get(index).copied(), outcome, &mut report);
            index += 1;
            offset += len;
            if report.terminal.is_some() {
                break;
            }
        }
        let attempted_ok = report.submitted + report.possibly_submitted;
        for &t in tickets.iter().skip(attempted_ok) {
            self.ledger.cancel(t);
        }
        if attempted_ok != 0 && !plan.source_routed() {
            self.adjunct_demand(now, plan.snapshot, plan.ip, plan.dscp, plan.flow_label, report.ip_len as u32);
        }
        if attempted_ok == 0 {
            return Err(DatagramError::NotSubmitted(
                report.terminal.unwrap_or(BackendOutcome::NotSubmitted),
            ));
        }
        Ok(report)
    }

    /// Clear DF on an atomic IPv4 packet, lease an Identification, and recompute the header checksum.
    //= https://www.rfc-editor.org/rfc/rfc6864#section-4.2
    //# The IPv4 ID of non-atomic datagrams MUST NOT be reused when sending a
    //# copy of an earlier non-atomic datagram.
    pub fn lease_df_clear(
        &mut self,
        now: Instant,
        ip: &mut [u8],
    ) -> Result<u16, IdentifierBackpressure> {
        let Ok(dst) = ntcp_ip::final_destination(ip) else {
            return Err(IdentifierBackpressure::Unavailable);
        };
        let src = IpAddr::V4(core::net::Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
        let mut id = 0;
        for _ in 0..2 {
            id = self.lease_identification(now, src, IpAddr::V4(dst), ip[9])? as u16;
            if id != 0 {
                break;
            }
        }
        if id == 0 {
            return Err(IdentifierBackpressure::Exhausted { retry_at: now.saturating_add(1) });
        }
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        clear_dont_fragment(ip);
        Ok(id)
    }

    /// Inverse of `lease_df_clear` for a held unfragmented IPv4 packet.
    pub fn restore_atomic_header(ip: &mut [u8]) -> bool {
        if ip.len() < ntcp_ip::IPV4_HEADER
            || ip[0] >> 4 != 4
            || ip[0] & 0x0f < 5
            || usize::from(ip[0] & 0x0f) * 4 > ip.len()
            || ip[6] & 0x7f != 0
            || ip[7] != 0
        {
            return false;
        }
        ip[4..6].fill(0);
        ip[6] |= 0x40;
        rechecksum_ipv4(ip);
        true
    }

    fn reserve_fragments(
        &mut self,
        endpoint: Option<&ntcp::Endpoint>,
        owner: crate::Owner,
        evidence: &[Evidence],
    ) -> Result<u64, Error> {
        let reserve = |host: &mut Self| {
            let index = host.ledger.admit(owner)?;
            host.ledger.reserve_group(index, evidence)
        };
        match (reserve(self), endpoint) {
            (Err(Error::Capacity), Some(ep)) => {
                self.maintain_ledger(ep);
                reserve(self)
            }
            (result, _) => result,
        }
    }
}

fn rechecksum_ipv4(ip: &mut [u8]) {
    let header = usize::from(ip[0] & 0x0f) * 4;
    ip[10..12].fill(0);
    let checksum = ntcp_ip_common::checksum(&ip[..header]);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
}

//= https://www.rfc-editor.org/rfc/rfc6864#section-4.3
//# IPv4 datagrams whose DF=1 MUST NOT be fragmented.
pub(crate) fn clear_dont_fragment(ip: &mut [u8]) {
    ip[6] &= !0x40;
    rechecksum_ipv4(ip);
}
