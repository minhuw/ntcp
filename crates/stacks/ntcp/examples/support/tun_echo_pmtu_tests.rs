use super::*;
use ntcp_io::PacketLayer;
use std::cell::Cell;

struct Backend {
    mtu: Option<u32>,
    errno: Option<i32>,
    queries: Cell<usize>,
    blocked: bool,
    rejected: bool,
    tx_errno: Option<i32>,
    attempts: usize,
    frames: Vec<Vec<u8>>,
}

impl Default for Backend {
    fn default() -> Self {
        Self {
            mtu: Some(MTU as u32),
            errno: None,
            queries: Cell::new(0),
            blocked: false,
            rejected: false,
            tx_errno: None,
            attempts: 0,
            frames: Vec::new(),
        }
    }
}

impl PacketIo for Backend {
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ip
    }
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
        self.queries.set(self.queries.get() + 1);
        match self.errno {
            Some(errno) => Err(io::Error::from_raw_os_error(errno)),
            None => Ok(self.mtu),
        }
    }
    fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(None)
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.attempts += 1;
        if let Some(errno) = self.tx_errno {
            return Err(io::Error::from_raw_os_error(errno));
        }
        if self.rejected {
            return Ok(TxOutcome::Rejected);
        }
        if self.blocked {
            return Ok(TxOutcome::WouldBlock);
        }
        self.frames.push(packet.to_vec());
        Ok(TxOutcome::Submitted)
    }
}

fn addresses(v6: bool) -> (SocketAddr, SocketAddr) {
    let (a, b) = if v6 {
        ("[2001:db8::1]:1234", "[2001:db8::2]:8080")
    } else {
        ("192.0.2.1:1234", "192.0.2.2:8080")
    };
    (a.parse().unwrap(), b.parse().unwrap())
}

// Whole replies only, the UDP echo's behavior before source fragmentation:
// evidence that relies on whole replies or the refusal wording selects it.
fn refuse_settings() -> DatagramSettings {
    DatagramSettings {
        udp_mode: UdpSendMode::Refuse,
        ..DatagramSettings::default()
    }
}

fn endpoint(local: IpAddr, timestamps: bool) -> (Endpoint, TunHost) {
    endpoint_with_options(local, timestamps, false)
}

fn endpoint_with_options(local: IpAddr, timestamps: bool, options: bool) -> (Endpoint, TunHost) {
    endpoint_with_settings(local, timestamps, options, &DatagramSettings::default())
}

fn endpoint_with_settings(
    local: IpAddr,
    timestamps: bool,
    options: bool,
    settings: &DatagramSettings,
) -> (Endpoint, TunHost) {
    let backend = Backend::default();
    let config = runtime_config(&backend, local, timestamps, true, options).unwrap();
    assert_eq!(backend.queries.get(), 1);
    let policy: Box<dyn Fn(AddressValidation) -> bool> = match local {
        IpAddr::V4(ip) => Box::new(tun_address_policy(ip, (ip, 24))),
        IpAddr::V6(ip) => Box::new(tun_v6_policy(ip)),
    };
    let mut endpoint = Endpoint::new(config.clone(), [7; 32], 0, policy).unwrap();
    let network = TunHost::attach_with(&mut endpoint, &config, local, settings).unwrap();
    (endpoint, network)
}

// These assertions use the same constructor, dispatcher and output loop as run.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.7
//= type=test
//= reason=The supplied fixed-1500 TUN embedding queries and validates the real backend MTU, enables PMTUD with or without PAWS, and dispatches checksummed ICMP PTB through live tuple and send-window sequence validation. Runtime-constructor and framed peer tests prove timestamp negotiation, IPv4 DF, bounded IPv4/IPv6 repairs, receiver/ACK byte progress, rejected feedback, committed-output retention, and ICMP-blackhole R1 fallback with ordinary congestion response and subsequent ACK-confirmed probing. This evidence covers the supplied embedding and existing core discovery, not arbitrary external embeddings, native IPv6 sockets or a full host ICMP service.
//# Setting the DF bit implies the use of Path MTU Discovery as described
//# in [RFC1191], [RFC1981], and [RFC4821]; thus, any TCP implementation
//# that implements PAWS MUST also implement Path MTU Discovery.
#[test]
fn runtime_mtu_and_option_selection() {
    for v6 in [false, true] {
        let local = addresses(v6).0.ip();
        for (timestamps, sack) in [(false, true), (true, false)] {
            let backend = Backend::default();
            let cfg = runtime_config(&backend, local, timestamps, sack, !v6).unwrap();
            assert_eq!(backend.queries.get(), 1);
            assert_eq!(cfg.connection.pmtud, Some(PmtudConfig::new(1500)));
            assert_eq!(cfg.connection.timestamps, timestamps);
            assert_eq!(cfg.connection.sack, sack);
            assert_eq!(cfg.ipv4_options_enabled, !v6);
            let payload = if v6 { 1460 } else { 1480 };
            assert_eq!(cfg.connection.send_ip_payload_limit, payload);
            assert_eq!(cfg.connection.mss, payload - 20);
            // No static receive limit: the managed offer is the Host's
            // derivation (asserted on the wire by Pair::with_options).
            assert_eq!(
                cfg.connection.receive_ip_payload_limit,
                ConnectionConfig::default().receive_ip_payload_limit
            );
            assert_eq!(cfg.connection.send_capacity, 65536);
            assert_eq!(cfg.connection.receive_capacity, 65536);
        }
        for mtu in [
            None,
            Some(0),
            Some(1280),
            Some(1499),
            Some(1501),
            Some(9000),
        ] {
            let backend = Backend {
                mtu,
                ..Default::default()
            };
            let error = runtime_config(&backend, local, true, false, false).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("1500"));
            assert_eq!(backend.queries.get(), 1);
        }
        let backend = Backend {
            errno: Some(libc::EIO),
            ..Default::default()
        };
        let error = runtime_config(&backend, local, false, false, false).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert_eq!(backend.queries.get(), 1);
    }
}

fn header(frame: &[u8]) -> usize {
    if frame[0] >> 4 == 6 {
        IPV6_HEADER
    } else {
        usize::from(frame[0] & 15) * 4
    }
}

// A TCP segment of a frame this embedding sent, checksummed over its final
// destination: after an SR route's Segment Routing Header, Segment List[0].
pub(super) fn segment(frame: &[u8]) -> ntcp::wire::Segment<'_> {
    let (ip, tcp) = if frame[0] >> 4 == 6 {
        let (ip, header, total, protocol) = ntcp_ip6::quote_header(frame).unwrap();
        assert_eq!((total, protocol), (frame.len(), 6));
        (ip, &frame[header..])
    } else {
        let p = ntcp_ip::parse(frame, false).unwrap();
        assert_eq!(
            u16::from_be_bytes([frame[6], frame[7]]),
            0x4000,
            "DF on every control/data/probe/repair"
        );
        (p.ip, p.payload)
    };
    ntcp::wire::parse(ip, tcp).unwrap()
}

pub(super) fn emit(
    network: &mut TunHost,
    endpoint: &mut Endpoint,
    time: u64,
    local: IpAddr,
) -> Vec<Vec<u8>> {
    let mut backend = Backend::default();
    let mut output = [0; MTU];
    let mut pending = None;
    transmit_frames(
        network,
        endpoint,
        time,
        &mut output,
        &mut pending,
        if local.is_ipv4() {
            IP_HEADER
        } else {
            IPV6_HEADER
        },
        &mut Sample(0x8000_0000 | (time / 1000) as u32),
        &mut backend,
    )
    .unwrap();
    assert!(pending.is_none());
    for frame in &backend.frames {
        segment(frame);
    }
    backend.frames
}

struct Pair {
    a: Endpoint,
    ahost: TunHost,
    b: Endpoint,
    bhost: TunHost,
    aid: ConnectionId,
    bid: ConnectionId,
    local: SocketAddr,
    remote: SocketAddr,
    time: u64,
}

impl Pair {
    fn new(v6: bool, timestamps: bool) -> Self {
        Self::with_options(v6, timestamps, false)
    }

    // `options`: the NTCP_IPV4_OPTIONS profile (IPv4 only).
    fn with_options(v6: bool, timestamps: bool, options: bool) -> Self {
        let (local, remote) = addresses(v6);
        let (mut a, mut ahost) = endpoint_with_options(local.ip(), timestamps, options);
        let (mut b, mut bhost) = endpoint_with_options(remote.ip(), timestamps, options);
        // Match run(): an active opener also retains its passive listener.
        a.listen(local, MAX_FLOWS).unwrap();
        let listener = b.listen(remote, MAX_FLOWS).unwrap();
        let cfg = runtime_config(&Backend::default(), local.ip(), timestamps, true, false).unwrap();
        let aid = a
            .connect_with_path_provider(
                0,
                local,
                remote,
                ntcp::ManagedOpenOptions {
                    transport: ntcp::ActiveOpenOptions::from(&cfg.connection),
                    dscp: cfg.dscp,
                    ipv4_options: Default::default(),
                    registration: None,
                    receive_authority: None,
                },
                &mut ahost.host,
            )
            .unwrap();
        for passive in [false, true] {
            let (from_host, from, to_host, to, destination, time, flags) = if passive {
                (
                    &mut bhost,
                    &mut b,
                    &mut ahost,
                    &mut a,
                    local.ip(),
                    2000,
                    ntcp::wire::SYN | ntcp::wire::ACK,
                )
            } else {
                (
                    &mut ahost,
                    &mut a,
                    &mut bhost,
                    &mut b,
                    remote.ip(),
                    1000,
                    ntcp::wire::SYN,
                )
            };
            let frames = emit(from_host, from, time, destination);
            assert_eq!(frames.len(), 1);
            let syn = segment(&frames[0]);
            assert_eq!(
                syn.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK),
                flags
            );
            // The SYN and SYN-ACK offer the sender Host's receive capability:
            // its one 1500-octet link, below the 65535/65575-octet reassembly
            // and 65575-octet backend receive capacity, less the base headers.
            let capability = from_host.host.receive_ip_capability(v6).unwrap();
            assert_eq!(syn.options.mss, Some(capability.mss()));
            assert_eq!(
                usize::from(capability.mss()),
                MTU - if v6 { IPV6_HEADER } else { IP_HEADER } - 20
            );
            assert_eq!(syn.options.timestamps.is_some(), timestamps);
            input_frame(to_host, to, time, &frames[0], destination, options, &mut Sample(0)).unwrap();
        }
        let final_ack = emit(&mut ahost, &mut a, 3000, local.ip());
        assert_eq!(final_ack.len(), 1);
        let ack = segment(&final_ack[0]);
        assert_eq!(
            ack.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK),
            ntcp::wire::ACK
        );
        assert!(ack.payload.is_empty());
        assert_eq!(ack.options.timestamps.is_some(), timestamps);
        for frame in final_ack {
            input_frame(&mut bhost, &mut b, 3000, &frame, remote.ip(), options, &mut Sample(0)).unwrap();
        }
        let bid = b.accept(listener).unwrap();
        for (e, id) in [(&a, aid), (&b, bid)] {
            assert_eq!(e.state(id).unwrap(), State::Established);
            assert_eq!(
                e.transport_info(id).unwrap().timestamps_negotiated,
                timestamps
            );
            assert_eq!(e.path_mtu_info(id).unwrap().unwrap().first_hop_mtu, 1500);
            // The 65536-byte send buffer is reported as configured and
            // rounded down to whole segments for admission (the IPv4
            // options profile's segments are smaller still).
            let info = e.transport_info(id).unwrap();
            assert_eq!(info.send_capacity, 65536);
            let q = info.mss as usize;
            assert_eq!(info.send_space, 65536 / q * q);
            if !options {
                assert_eq!(
                    (info.mss, info.send_space),
                    match (v6, timestamps) {
                        (false, false) => (1460, 44 * 1460),
                        (false, true) => (1448, 45 * 1448),
                        (true, false) => (1440, 45 * 1440),
                        (true, true) => (1428, 45 * 1428),
                    }
                );
            }
        }
        Self {
            a,
            ahost,
            b,
            bhost,
            aid,
            bid,
            local,
            remote,
            time: 3000,
        }
    }

    fn next_timeout(&mut self) {
        let deadline = [self.a.next_deadline(), self.b.next_deadline()]
            .into_iter()
            .flatten()
            .min()
            .expect("outstanding data needs a deadline");
        assert!(deadline >= self.time);
        self.time = deadline;
        self.a.on_timeout(self.time, BUDGET).unwrap();
        self.b.on_timeout(self.time, BUDGET).unwrap();
    }

    // Drop only packets larger than this path. No synthetic ACKs or private
    // transport controls: every byte and ACK traverses the runtime dispatcher.
    fn progress(&mut self, path: usize, expected: &[u8]) -> (usize, Vec<Vec<u8>>) {
        let mut received = Vec::new();
        let mut sent = Vec::new();
        let mut drops = 0;
        for _ in 0..200 {
            for frame in emit(&mut self.ahost, &mut self.a, self.time, self.local.ip()) {
                let tcp = segment(&frame);
                if !tcp.payload.is_empty() {
                    assert!(tcp.options.timestamps.is_some());
                }
                if frame.len() > path {
                    drops += 1;
                } else {
                    input_frame(
                        &mut self.bhost,
                        &mut self.b,
                        self.time,
                        &frame,
                        self.remote.ip(),
                        false,
                        &mut Sample(0),
                    )
                    .unwrap();
                }
                sent.push(frame);
            }
            let mut bytes = [0; 65536];
            match self.b.read(self.bid, &mut bytes) {
                Ok(n) => received.extend_from_slice(&bytes[..n]),
                Err(EndpointError::Connection(Error::WouldBlock)) => {}
                other => panic!("receiver: {other:?}"),
            }
            for frame in emit(&mut self.bhost, &mut self.b, self.time, self.remote.ip()) {
                input_frame(
                    &mut self.ahost,
                    &mut self.a,
                    self.time,
                    &frame,
                    self.local.ip(),
                    false,
                    &mut Sample(0),
                )
                .unwrap();
            }
            let info = self.a.transport_info(self.aid).unwrap();
            if received.len() == expected.len() && info.unacked == 0 && info.notsent_bytes == 0 {
                assert_eq!(
                    received, expected,
                    "ordered stream, no missing or duplicated bytes"
                );
                assert!(matches!(
                    self.b.read(self.bid, &mut bytes),
                    Err(EndpointError::Connection(Error::WouldBlock))
                ));
                return (drops, sent);
            }
            self.next_timeout();
        }
        panic!(
            "receiver stalled at {}/{}: {:?}",
            received.len(),
            expected.len(),
            self.a.transport_info(self.aid)
        );
    }
}


// Construct a checksummed PTB with a minimum quote of an actual emitted frame.
// The source is an intermediate router, deliberately distinct from either peer.
fn ptb(frame: &[u8], mtu: u32) -> Vec<u8> {
    let h = header(frame);
    let v6 = frame[0] >> 4 == 6;
    let mut packet = vec![0; h + 8 + h + 8];
    packet[..h].copy_from_slice(&frame[..h]);
    if v6 {
        packet[8..24].copy_from_slice(&"2001:db8::fe".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&frame[8..24]);
        packet[4..6].copy_from_slice(&((8 + h + 8) as u16).to_be_bytes());
        packet[6] = 58;
    } else {
        packet[12..16].copy_from_slice(&[192, 0, 2, 254]);
        packet[16..20].copy_from_slice(&frame[12..16]);
        let total = packet.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[9] = 1;
    }
    packet[h] = if v6 { 2 } else { 3 };
    packet[h + 1] = if v6 { 0 } else { 4 };
    packet[h + 4..h + 8].copy_from_slice(&mtu.to_be_bytes());
    packet[h + 8..].copy_from_slice(&frame[..h + 8]);
    seal_feedback(&mut packet);
    packet
}

fn seal_ip(packet: &mut [u8]) {
    packet[10..12].fill(0);
    let sum = checksum(&packet[..header(packet)]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
}

fn seal_feedback(packet: &mut [u8]) {
    let h = header(packet);
    packet[h + 2..h + 4].fill(0);
    let sum = if packet[0] >> 4 == 6 {
        ntcp_icmp::icmpv6_checksum(
            IpMetadata {
                source: Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()).into(),
                destination: Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()).into(),
            },
            &packet[h..],
        )
        .unwrap()
    } else {
        seal_ip(packet);
        checksum(&packet[h..])
    };
    packet[h + 2..h + 4].copy_from_slice(&sum.to_be_bytes());
}


//= https://www.rfc-editor.org/rfc/rfc7323#section-5.7
//= type=test
//= reason=The supplied fixed-1500 TUN embedding queries and validates the real backend MTU, enables PMTUD with or without PAWS, and dispatches checksummed ICMP PTB through live tuple and send-window sequence validation. Runtime-constructor and framed peer tests prove timestamp negotiation, IPv4 DF, bounded IPv4/IPv6 repairs, receiver/ACK byte progress, rejected feedback, committed-output retention, and ICMP-blackhole R1 fallback with ordinary congestion response and subsequent ACK-confirmed probing. This evidence covers the supplied embedding and existing core discovery, not arbitrary external embeddings, native IPv6 sockets or a full host ICMP service.
//# Setting the DF bit implies the use of Path MTU Discovery as described
//# in [RFC1191], [RFC1981], and [RFC4821]; thus, any TCP implementation
//# that implements PAWS MUST also implement Path MTU Discovery.
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Host fragmentation mimics IPv6 and happens only in the host: Host UDP datagrams in Fragment mode and the Host's Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) leave through one datagram emitter (Host::transmit, crates/stacks/ntcp-host/src/emitter.rs) that cuts an IPv4 datagram larger than the connectionless effective size with ntcp_ip::Fragmenter, which sets DF on every fragment, just as it cuts IPv6 (every fragment repeats the unfragmentable part, the base header and on an owner-configured Segment Routing route its Segment Routing Header, before the Fragment header, and the first fragment holds the complete upper-layer header); the atomic IPv4 encoder (encode_present) sets DF on every unfragmented packet, and TCP never enters source fragmentation. Host tests assert DF on every IPv4 fragment and packet of a fragmented send, the tun_echo IPv4 path asserts DF on TCP packets and PLPMTUD probes, and the integration/rfc_host fragment, fragment-ptb and adjunct-silence cases check DF on every captured IPv4 fragment and probe. User disposition of the SHOULD (recorded): an application that sets IP_MTU_DISCOVER=IP_PMTUDISC_DONT on a native socket gets its ordinary IPv4 TCP output without DF, an application-requested exception; every such packet carries an Identification leased from the Host allocator for its (source, destination, TCP) tuple, the RFC 6864 ceiling holds the packet instead of reusing a value, its PLPMTUD probes keep DF and TCP is never source-fragmented (ntcp-socket tests managed_dont_leases_identifiers_keeps_df_on_probes_and_holds_at_the_ceiling and dont_packets_are_identified_from_startup). User disposition for administratively flagged routes (recorded decision B): on an IPv4 route or path whose owner disabled discovery (RFC 1191 section 6.6, which RFC 4821 does not update) every packet of TCP, Host::udp_send, Host::udp_send_datagram and Echo replies, Host source fragments included, leaves DF clear with a leased Identification and a recomputed header checksum under the RFC 1122 section 3.3.3 sending limit, and no probe is sent there; fragments on enabled routes keep DF (ntcp-host tests disabled_ipv4_route_clears_df_on_udp_datagrams_and_source_fragments, disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments and disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams).
//# All hosts SHOULD use IPv4 fragmentation in a mode that mimics IPv6 functionality. All fragmentation SHOULD be done on the host, and all IPv4 packets, including fragments, SHOULD have the DF bit set such that they will not be fragmented (again) in the network. See Section 8.
#[test]
fn runtime_ptb_repairs_and_receiver_ack_progress() {
    for v6 in [false, true] {
        let mut p = Pair::new(v6, true);
        let payload: Vec<u8> = (0..12000).map(|n| (n % 251) as u8).collect();
        assert_eq!(p.a.write(p.aid, &payload).unwrap(), payload.len());
        let frames = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
        let original = &frames[0];
        let path = if v6 { 1280 } else { 1006 };
        assert!(original.len() > path);
        assert!(segment(original).options.timestamps.is_some());
        let report = ptb(original, path as u32);
        assert_ne!(
            ntcp_icmp::decode_icmp(&report).unwrap().outer.source,
            p.remote.ip()
        );
        input_frame(
            &mut p.ahost,
            &mut p.a,
            p.time,
            &report,
            p.local.ip(),
            false,
            &mut Sample(0),
        )
        .unwrap();
        assert_eq!(
            p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu,
            path as u32
        );
        let (_, repairs) = p.progress(path, &payload);
        assert!(!repairs.is_empty());
        assert!(
            repairs.iter().all(|frame| frame.len() <= path),
            "full IP budget including timestamp overhead"
        );
        assert!(repairs.iter().any(|f| {
            segment(f).header.sequence == segment(original).header.sequence
                && f.len() < original.len()
        }));
        let before = p.a.path_mtu_info(p.aid).unwrap();
        // An acknowledged original quote is stale, even with a lower candidate.
        let stale = ptb(original, if v6 { 1280 } else { 508 });
        input_frame(
            &mut p.ahost,
            &mut p.a,
            p.time,
            &stale,
            p.local.ip(),
            false,
            &mut Sample(0),
        )
        .unwrap();
        assert_eq!(p.a.path_mtu_info(p.aid).unwrap(), before);
    }
}


//= https://www.rfc-editor.org/rfc/rfc7323#section-5.7
//= type=test
//= reason=The supplied fixed-1500 TUN embedding queries and validates the real backend MTU, enables PMTUD with or without PAWS, and dispatches checksummed ICMP PTB through live tuple and send-window sequence validation. Runtime-constructor and framed peer tests prove timestamp negotiation, IPv4 DF, bounded IPv4/IPv6 repairs, receiver/ACK byte progress, rejected feedback, committed-output retention, and ICMP-blackhole R1 fallback with ordinary congestion response and subsequent ACK-confirmed probing. This evidence covers the supplied embedding and existing core discovery, not arbitrary external embeddings, native IPv6 sockets or a full host ICMP service.
//# Setting the DF bit implies the use of Path MTU Discovery as described
//# in [RFC1191], [RFC1981], and [RFC4821]; thus, any TCP implementation
//# that implements PAWS MUST also implement Path MTU Discovery.
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Host fragmentation mimics IPv6 and happens only in the host: Host UDP datagrams in Fragment mode and the Host's Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) leave through one datagram emitter (Host::transmit, crates/stacks/ntcp-host/src/emitter.rs) that cuts an IPv4 datagram larger than the connectionless effective size with ntcp_ip::Fragmenter, which sets DF on every fragment, just as it cuts IPv6 (every fragment repeats the unfragmentable part, the base header and on an owner-configured Segment Routing route its Segment Routing Header, before the Fragment header, and the first fragment holds the complete upper-layer header); the atomic IPv4 encoder (encode_present) sets DF on every unfragmented packet, and TCP never enters source fragmentation. Host tests assert DF on every IPv4 fragment and packet of a fragmented send, the tun_echo IPv4 path asserts DF on TCP packets and PLPMTUD probes, and the integration/rfc_host fragment, fragment-ptb and adjunct-silence cases check DF on every captured IPv4 fragment and probe. User disposition of the SHOULD (recorded): an application that sets IP_MTU_DISCOVER=IP_PMTUDISC_DONT on a native socket gets its ordinary IPv4 TCP output without DF, an application-requested exception; every such packet carries an Identification leased from the Host allocator for its (source, destination, TCP) tuple, the RFC 6864 ceiling holds the packet instead of reusing a value, its PLPMTUD probes keep DF and TCP is never source-fragmented (ntcp-socket tests managed_dont_leases_identifiers_keeps_df_on_probes_and_holds_at_the_ceiling and dont_packets_are_identified_from_startup). User disposition for administratively flagged routes (recorded decision B): on an IPv4 route or path whose owner disabled discovery (RFC 1191 section 6.6, which RFC 4821 does not update) every packet of TCP, Host::udp_send, Host::udp_send_datagram and Echo replies, Host source fragments included, leaves DF clear with a leased Identification and a recomputed header checksum under the RFC 1122 section 3.3.3 sending limit, and no probe is sent there; fragments on enabled routes keep DF (ntcp-host tests disabled_ipv4_route_clears_df_on_udp_datagrams_and_source_fragments, disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments and disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams).
//# All hosts SHOULD use IPv4 fragmentation in a mode that mimics IPv6 functionality. All fragmentation SHOULD be done on the host, and all IPv4 packets, including fragments, SHOULD have the DF bit set such that they will not be fragmented (again) in the network. See Section 8.
#[test]
fn runtime_icmp_blackhole_falls_back_with_paws_and_congestion_response() {
    for v6 in [false, true] {
        let mut p = Pair::new(v6, true);
        let payload: Vec<u8> = (0..12000).map(|n| (n % 239) as u8).collect();
        p.a.write(p.aid, &payload).unwrap();
        let original = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
        let path = if v6 { 1280 } else { 1024 };
        assert!(original.iter().any(|f| f.len() > path));
        let initial = p.a.transport_info(p.aid).unwrap();
        // Suppress all ICMP. Drive the real RTO deadlines to R1, checking the
        // ordinary timeout congestion response before allowing smaller repairs.
        for count in 1..=3 {
            let backoff = p.a.transport_info(p.aid).unwrap().rto_backoff;
            for _ in 0..16 {
                p.next_timeout();
                if p.a.transport_info(p.aid).unwrap().rto_backoff > backoff {
                    break;
                }
                // Tail-loss probes also disappear into the same black hole.
                emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
            }
            let info = p.a.transport_info(p.aid).unwrap();
            assert!(info.rto_backoff > backoff);
            assert_eq!(info.cwnd, info.mss);
            assert!(info.ssthresh < initial.cwnd);
            let mtu = p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu;
            assert_eq!(mtu, if count < 3 { 1500 } else { path as u32 });
            if count < 3 {
                let retries = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
                assert!(retries.iter().any(|f| f.len() > path));
            }
        }
        let (drops, repairs) = p.progress(path, &payload);
        assert_eq!(drops, 0);
        assert!(repairs.iter().all(|f| f.len() <= path));
        assert!(
            repairs
                .iter()
                .any(|f| segment(f).header.sequence == segment(&original[0]).header.sequence)
        );
        // After the existing cooldown expires, a repaired path may grow again.
        // Admit this later flight on the restored 1500-byte path. Its first
        // larger packet is a real PLPMTUD probe, with DF checked by segment().
        p.next_timeout();
        let followup = vec![0x93; 60000];
        p.a.write(p.aid, &followup).unwrap();
        let probes = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
        let mut largest = probes.iter().map(Vec::len).max().unwrap_or(0);
        for frame in probes {
            assert!(segment(&frame).options.timestamps.is_some());
            input_frame(
                &mut p.bhost,
                &mut p.b,
                p.time,
                &frame,
                p.remote.ip(),
                false,
                &mut Sample(0),
            )
            .unwrap();
        }
        let (_, later) = p.progress(MTU, &followup);
        largest = largest.max(later.iter().map(Vec::len).max().unwrap_or(0));
        assert!(
            largest > path && largest <= MTU,
            "ACK-driven congestion credit admits a larger probe"
        );
        assert!(p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu > path as u32);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7323#section-5.7
//= type=test
//= reason=The supplied fixed-1500 TUN embedding queries and validates the real backend MTU, enables PMTUD with or without PAWS, and dispatches checksummed ICMP PTB through live tuple and send-window sequence validation. Runtime-constructor and framed peer tests prove timestamp negotiation, IPv4 DF, bounded IPv4/IPv6 repairs, receiver/ACK byte progress, rejected feedback, committed-output retention, and ICMP-blackhole R1 fallback with ordinary congestion response and subsequent ACK-confirmed probing. This evidence covers the supplied embedding and existing core discovery, not arbitrary external embeddings, native IPv6 sockets or a full host ICMP service.
//# Setting the DF bit implies the use of Path MTU Discovery as described
//# in [RFC1191], [RFC1981], and [RFC4821]; thus, any TCP implementation
//# that implements PAWS MUST also implement Path MTU Discovery.
#[test]
fn runtime_dispatch_rejects_uncorrelated_or_malformed_feedback() {
    for v6 in [false, true] {
        let mut p = Pair::new(v6, true);
        p.a.write(p.aid, &[0x5a; 12000]).unwrap();
        let original = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip()).remove(0);
        let h = header(&original);
        let path = if v6 { 1280 } else { 1006 };
        let valid = ptb(&original, path);
        let mut cases = Vec::new();
        for cut in 0..valid.len() {
            cases.push(("truncated", valid[..cut].to_vec(), p.local.ip()));
        }
        let mut bad = valid.clone();
        bad[h + 2] ^= 1;
        cases.push(("ICMP checksum", bad, p.local.ip()));
        for (name, offset) in [
            ("quoted destination", if v6 { 24 } else { 16 }),
            ("quoted source", if v6 { 8 } else { 12 }),
            ("source port", h),
            ("destination port", h + 2),
        ] {
            let mut quote = original.clone();
            quote[offset] ^= 1;
            if !v6 {
                seal_ip(&mut quote);
            }
            cases.push((name, ptb(&quote, path), p.local.ip()));
        }
        // RFC 5927 section 4.1, as Linux (91e356a): the sequence must lie in
        // the sent window, which half the sequence space away never does.
        let mut quote = original.clone();
        quote[h + 4] ^= 0x80;
        cases.push(("out-of-window sequence", ptb(&quote, path), p.local.ip()));
        // The acknowledged SYN's sequence, with a quoted length that leaves
        // no payload past the data TCP header: nothing outstanding.
        let mut quote = original.clone();
        let stale_sequence = segment(&original).header.sequence.wrapping_sub(1);
        quote[h + 4..h + 8].copy_from_slice(&stale_sequence.to_be_bytes());
        let len_offset = if v6 { 4 } else { 2 };
        let bare = (if v6 { 0 } else { h }) + 20 + 12;
        quote[len_offset..len_offset + 2].copy_from_slice(&(bare as u16).to_be_bytes());
        if !v6 {
            seal_ip(&mut quote);
        }
        cases.push((
            "already acknowledged SYN sequence",
            ptb(&quote, path),
            p.local.ip(),
        ));
        // The acknowledged SYN's sequence with the full quoted length, whose
        // span reaches outstanding data: below SND.UNA, which Linux's
        // tcp_v4_err/tcp_v6_err refuse whatever the span (OutOfWindowIcmps).
        let mut quote = original.clone();
        quote[h + 4..h + 8].copy_from_slice(&stale_sequence.to_be_bytes());
        cases.push((
            "from the acknowledged SYN into outstanding data",
            ptb(&quote, path),
            p.local.ip(),
        ));
        let mut bad = valid.clone();
        bad[h + 8] ^= 0x10;
        seal_feedback(&mut bad);
        cases.push(("inner version", bad, p.local.ip()));
        if !v6 {
            let mut bad = valid.clone();
            bad[h + 8 + 10] ^= 1;
            seal_feedback(&mut bad);
            cases.push(("inner checksum", bad, p.local.ip()));
        }
        let mut bad = valid.clone();
        let destination = if v6 { 39 } else { 19 };
        bad[destination] ^= 1;
        seal_feedback(&mut bad);
        cases.push(("outer destination", bad, p.local.ip()));
        let mut bad = valid.clone();
        bad[h] = if v6 { 1 } else { 11 };
        bad[h + 1] = 0;
        seal_feedback(&mut bad);
        cases.push(("non PTB", bad, p.local.ip()));
        for mtu in [1500, 2000] {
            cases.push(("nondecreasing", ptb(&original, mtu), p.local.ip()));
        }
        if v6 {
            cases.push(("below IPv6 floor", ptb(&original, 1279), p.local.ip()));
        }
        cases.push(("wrong configured destination", valid.clone(), p.remote.ip()));
        cases.push(("wrong configured family", valid, addresses(!v6).0.ip()));
        let before = p.a.path_mtu_info(p.aid).unwrap();
        let transport = p.a.transport_info(p.aid).unwrap();
        let buffers = p.a.buffer_bytes();
        let deadline = p.a.next_deadline();
        for (name, report, configured) in cases {
            input_frame(
                &mut p.ahost,
                &mut p.a,
                p.time,
                &report,
                configured,
                false,
                &mut Sample(0),
            )
            .unwrap();
            assert_eq!(p.a.path_mtu_info(p.aid).unwrap(), before, "{v6}: {name}");
            assert_eq!(p.a.transport_info(p.aid).unwrap(), transport, "{name}");
            assert_eq!(p.a.buffer_bytes(), buffers, "{name}");
            assert_eq!(p.a.next_deadline(), deadline, "{name}");
            // Even a valid report cannot instantiate an unknown TCP connection.
            let (mut empty, mut empty_host) = endpoint(p.local.ip(), true);
            let reserved_storage = empty.buffer_bytes();
            empty.listen(p.local, 1).unwrap();
            input_frame(
                &mut empty_host,
                &mut empty,
                p.time,
                &report,
                configured,
                false,
                &mut Sample(0),
            )
            .unwrap();
            assert_eq!(empty.buffer_bytes(), reserved_storage, "{name}");
            assert_eq!(
                empty.connection_id(Tuple {
                    local: p.local,
                    remote: p.remote
                }),
                None
            );
            assert!(emit(&mut empty_host, &mut empty, p.time, p.local.ip()).is_empty());
        }
        // Positive control on the identical flight after every rejected report.
        input_frame(
            &mut p.ahost,
            &mut p.a,
            p.time,
            &ptb(&original, path),
            p.local.ip(),
            false,
            &mut Sample(0),
        )
        .unwrap();
        assert_eq!(p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu, path);
        // The four-tuple and an in-window sequence are all a quote must keep
        // (RFC 5927 section 4.1 and Linux tcp_v4_err/tcp_v6_err: SND.UNA <=
        // sequence <= SND.NXT): a later sequence of the outstanding segment,
        // or another quoted length, is the connection's too, each on a fresh
        // flight.
        let in_window: [(&str, fn(&mut Vec<u8>, usize, bool)); 2] = [
            ("later in-window sequence", |quote, h, _| {
                let sequence = u32::from_be_bytes(quote[h + 4..h + 8].try_into().unwrap());
                quote[h + 4..h + 8].copy_from_slice(&sequence.wrapping_add(1).to_be_bytes());
            }),
            ("another quoted length", |quote, _, v6| {
                let at = if v6 { 4 } else { 2 };
                let size = u16::from_be_bytes([quote[at], quote[at + 1]]) + 1;
                quote[at..at + 2].copy_from_slice(&size.to_be_bytes());
                if !v6 {
                    seal_ip(quote);
                }
            }),
        ];
        for (name, forge) in in_window {
            let mut p = Pair::new(v6, true);
            p.a.write(p.aid, &[0x5a; 12000]).unwrap();
            let mut quote = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip()).remove(0);
            forge(&mut quote, h, v6);
            input_frame(
                &mut p.ahost,
                &mut p.a,
                p.time,
                &ptb(&quote, path),
                p.local.ip(),
                false,
                &mut Sample(0),
            )
            .unwrap();
            assert_eq!(
                p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu,
                path,
                "{v6}: {name}"
            );
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7323#section-5.7
//= type=test
//= reason=The supplied fixed-1500 TUN embedding queries and validates the real backend MTU, enables PMTUD with or without PAWS, and dispatches checksummed ICMP PTB through live tuple and send-window sequence validation. Runtime-constructor and framed peer tests prove timestamp negotiation, IPv4 DF, bounded IPv4/IPv6 repairs, receiver/ACK byte progress, rejected feedback, committed-output retention, and ICMP-blackhole R1 fallback with ordinary congestion response and subsequent ACK-confirmed probing. This evidence covers the supplied embedding and existing core discovery, not arbitrary external embeddings, native IPv6 sockets or a full host ICMP service.
//# Setting the DF bit implies the use of Path MTU Discovery as described
//# in [RFC1191], [RFC1981], and [RFC4821]; thus, any TCP implementation
//# that implements PAWS MUST also implement Path MTU Discovery.
#[test]
fn runtime_ptb_does_not_overwrite_a_committed_blocked_frame() {
    for v6 in [false, true] {
        let mut p = Pair::new(v6, true);
        let first_len = if v6 { 1428 } else { 1448 };
        let payload = vec![0x6d; first_len + 12000];
        p.a.write(p.aid, &payload[..first_len]).unwrap();
        let submitted = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
        assert_eq!(submitted.len(), 1);
        assert_eq!(submitted[0].len(), MTU);
        p.a.write(p.aid, &payload[first_len..]).unwrap();
        let mut backend = Backend {
            blocked: true,
            ..Default::default()
        };
        let mut output = [0; MTU];
        let mut pending = None;
        let h = if v6 { IPV6_HEADER } else { IP_HEADER };
        transmit_frames(
            &mut p.ahost,
            &mut p.a,
            p.time,
            &mut output,
            &mut pending,
            h,
            &mut Sample(0),
            &mut backend,
        )
        .unwrap();
        let selected = output[..pending.as_ref().unwrap().len].to_vec();
        let attempt = pending.as_ref().unwrap().attempt;
        let path = if v6 { 1280 } else { 1006 };
        assert!(selected.len() > path);
        // Feedback quotes a genuinely Submitted packet, not the held attempt.
        let report = ptb(&submitted[0], path as u32);
        for _ in 0..BUDGET {
            input_frame(
                &mut p.ahost,
                &mut p.a,
                p.time,
                &report,
                p.local.ip(),
                false,
                &mut Sample(0),
            )
            .unwrap();
        }
        assert!(
            !p.ahost.can_receive(),
            "full retention backpressures TUN reads"
        );
        assert_eq!(p.ahost.received.len(), BUDGET);
        assert_eq!(p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu, 1500);
        let transport = p.a.transport_info(p.aid).unwrap();
        for _ in 0..3 {
            p.ahost.replay(&mut p.a, p.time).unwrap();
            transmit_frames(
                &mut p.ahost,
                &mut p.a,
                p.time,
                &mut output,
                &mut pending,
                h,
                &mut Sample(0),
                &mut backend,
            )
            .unwrap();
            assert_eq!(pending.as_ref().unwrap().attempt, attempt);
            assert_eq!(&output[..pending.as_ref().unwrap().len], selected);
            assert_eq!(p.a.transport_info(p.aid).unwrap(), transport);
            assert!(backend.frames.is_empty());
        }
        backend.blocked = false;
        transmit_frames(
            &mut p.ahost,
            &mut p.a,
            p.time,
            &mut output,
            &mut pending,
            h,
            &mut Sample(0),
            &mut backend,
        )
        .unwrap();
        assert!(pending.is_none());
        assert!(p.ahost.can_receive());
        assert!(p.ahost.received.is_empty());
        assert_eq!(backend.frames[0], selected);
        assert_eq!(backend.frames.iter().filter(|f| **f == selected).count(), 1);
        assert_eq!(
            p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu,
            path as u32
        );
        // The two already Submitted oversized packets disappear at the path;
        // only subsequent fitting repairs reach the real peer.
        for frame in &backend.frames[1..] {
            assert!(frame.len() <= path);
            segment(frame);
            input_frame(
                &mut p.bhost,
                &mut p.b,
                p.time,
                frame,
                p.remote.ip(),
                false,
                &mut Sample(0),
            )
            .unwrap();
        }
        p.progress(path, &payload);
    }
}

