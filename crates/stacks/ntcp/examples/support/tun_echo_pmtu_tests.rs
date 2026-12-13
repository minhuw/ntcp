use super::*;
use ntcp_io::PacketLayer;
use ntcp_ip_common::checksum;
use std::cell::Cell;

pub(super) struct Backend { mtu: Option<u32>, errno: Option<i32>, queries: Cell<usize>, blocked: bool, pub(super) frames: Vec<Vec<u8>> }
impl Default for Backend {
    fn default() -> Self { Self { mtu: Some(MTU as u32), errno: None, queries: Cell::new(0), blocked: false, frames: Vec::new() } }
}
impl PacketIo for Backend {
    fn layer(&self) -> PacketLayer { PacketLayer::Ip }
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> { self.queries.set(self.queries.get() + 1); self.errno.map_or(Ok(self.mtu), |e| Err(io::Error::from_raw_os_error(e))) }
    fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn transmit(&mut self, p: &[u8]) -> io::Result<TxOutcome> { if self.blocked { return Ok(TxOutcome::WouldBlock); } self.frames.push(p.to_vec()); Ok(TxOutcome::Submitted) }
}

fn addresses(v6: bool) -> (SocketAddr, SocketAddr) {
    let (a, b) = if v6 { ("[2001:db8::1]:1234", "[2001:db8::2]:8080") } else { ("192.0.2.1:1234", "192.0.2.2:8080") };
    (a.parse().unwrap(), b.parse().unwrap())
}

fn feed(h: &mut TunHost, ep: &mut Endpoint, t: u64, pkt: &[u8], dst: IpAddr) {
    input_frame(h, ep, t, pkt, dst, false, &mut Sample(0)).unwrap();
}

fn endpoint(local: IpAddr, ts: bool) -> (Endpoint, TunHost) {
    let b = Backend::default();
    let cfg = runtime_config(&b, local, ts, true, false).unwrap();
    assert_eq!(b.queries.get(), 1);
    let pol: Box<dyn Fn(AddressValidation) -> bool> = match local { IpAddr::V4(ip) => Box::new(tun_address_policy(ip, (ip, 24))), IpAddr::V6(ip) => Box::new(tun_v6_policy(ip)) };
    let mut ep = Endpoint::new(cfg.clone(), [7; 32], 0, pol).unwrap();
    let net = TunHost::attach(&mut ep, &cfg, local).unwrap();
    (ep, net)
}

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
        for (ts, sack) in [(false, true), (true, false)] {
            let (b, pay) = (Backend::default(), if v6 { 1460 } else { 1480 });
            let cfg = runtime_config(&b, local, ts, sack, !v6).unwrap();
            assert_eq!((b.queries.get(), cfg.connection.pmtud, cfg.connection.timestamps, cfg.connection.sack, cfg.ipv4_options_enabled), (1, Some(PmtudConfig::new(1500)), ts, sack, !v6));
            assert_eq!((cfg.connection.send_ip_payload_limit, cfg.connection.mss, cfg.connection.receive_ip_payload_limit, cfg.connection.send_capacity, cfg.connection.receive_capacity), (pay, pay - 20, ConnectionConfig::default().receive_ip_payload_limit, 65536, 65536));
        }
        for mtu in [None, Some(0), Some(1280), Some(1499), Some(1501), Some(9000)] {
            let b = Backend { mtu, ..Default::default() };
            let e = runtime_config(&b, local, true, false, false).unwrap_err();
            assert_eq!((e.kind(), e.to_string().contains("1500"), b.queries.get()), (io::ErrorKind::InvalidInput, true, 1));
        }
        let b = Backend { errno: Some(libc::EIO), ..Default::default() };
        assert_eq!((runtime_config(&b, local, false, false, false).unwrap_err().raw_os_error(), b.queries.get()), (Some(libc::EIO), 1));
    }
}

fn header(f: &[u8]) -> usize { if f[0] >> 4 == 6 { IPV6_HEADER } else { usize::from(f[0] & 15) * 4 } }

pub(super) fn segment(f: &[u8]) -> ntcp::wire::Segment<'_> {
    let (ip, tcp) = if f[0] >> 4 == 6 {
        let (ip, h, total, proto) = ntcp_ip6::quote_header(f).unwrap();
        assert_eq!((total, proto), (f.len(), 6));
        (ip, &f[h..])
    } else {
        let p = ntcp_ip::parse(f, false).unwrap();
        assert_eq!(u16::from_be_bytes([f[6], f[7]]), 0x4000);
        (p.ip, p.payload)
    };
    ntcp::wire::parse(ip, tcp).unwrap()
}

pub(super) fn emit(net: &mut TunHost, ep: &mut Endpoint, t: u64, local: IpAddr) -> Vec<Vec<u8>> {
    let (mut b, mut out, mut pend) = (Backend::default(), [0; MTU], None);
    let h = if local.is_ipv4() { IP_HEADER } else { IPV6_HEADER };
    transmit_frames(net, ep, t, &mut out, &mut pend, h, &mut Sample(0x8000_0000 | (t / 1000) as u32), &mut b).unwrap();
    assert!(pend.is_none());
    for f in &b.frames { segment(f); }
    b.frames
}

struct Pair { a: Endpoint, ahost: TunHost, b: Endpoint, bhost: TunHost, aid: ConnectionId, bid: ConnectionId, local: SocketAddr, remote: SocketAddr, time: u64 }
impl Pair {
    fn new(v6: bool, ts: bool) -> Self {
        let (local, remote) = addresses(v6);
        let ((mut a, mut ahost), (mut b, mut bhost)) = (endpoint(local.ip(), ts), endpoint(remote.ip(), ts));
        a.listen(local, MAX_FLOWS).unwrap();
        let listener = b.listen(remote, MAX_FLOWS).unwrap();
        let cfg = runtime_config(&Backend::default(), local.ip(), ts, true, false).unwrap();
        let aid = a.connect_with_path_provider(0, local, remote, ntcp::ManagedOpenOptions { transport: (&cfg.connection).into(), dscp: 0, ipv4_options: Default::default(), registration: None, receive_authority: None }, &mut ahost.host).unwrap();
        for passive in [false, true] {
            let (fh, f, th, t, dst, now, flags) = if passive { (&mut bhost, &mut b, &mut ahost, &mut a, local.ip(), 2000, ntcp::wire::SYN | ntcp::wire::ACK) } else { (&mut ahost, &mut a, &mut bhost, &mut b, remote.ip(), 1000, ntcp::wire::SYN) };
            let frames = emit(fh, f, now, dst);
            let (syn, cap) = (segment(&frames[0]), fh.host.receive_ip_capability(v6).unwrap());
            assert_eq!((frames.len(), syn.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), syn.options.mss, syn.options.timestamps.is_some(), usize::from(cap.mss())), (1, flags, Some(cap.mss()), ts, MTU - if v6 { IPV6_HEADER } else { IP_HEADER } - 20));
            feed(th, t, now, &frames[0], dst);
        }
        let ack_frames = emit(&mut ahost, &mut a, 3000, local.ip());
        let ack = segment(&ack_frames[0]);
        assert_eq!((ack_frames.len(), ack.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), ack.payload.is_empty(), ack.options.timestamps.is_some()), (1, ntcp::wire::ACK, true, ts));
        feed(&mut bhost, &mut b, 3000, &ack_frames[0], remote.ip());
        let bid = b.accept(listener).unwrap();
        for (e, id) in [(&a, aid), (&b, bid)] {
            let info = e.transport_info(id).unwrap();
            assert_eq!((e.state(id).unwrap(), info.timestamps_negotiated, e.path_mtu_info(id).unwrap().unwrap().first_hop_mtu, info.send_capacity), (State::Established, ts, 1500, 65536));
            assert_eq!((info.mss, info.send_space), match (v6, ts) { (false, false) => (1460, 44 * 1460), (false, true) => (1448, 45 * 1448), (true, false) => (1440, 45 * 1440), (true, true) => (1428, 45 * 1428) });
        }
        Self { a, ahost, b, bhost, aid, bid, local, remote, time: 3000 }
    }
    fn next_timeout(&mut self) {
        let d = [self.a.next_deadline(), self.b.next_deadline()].into_iter().flatten().min().unwrap();
        assert!(d >= self.time); self.time = d;
        self.a.on_timeout(d, BUDGET).unwrap(); self.b.on_timeout(d, BUDGET).unwrap();
    }
    fn progress(&mut self, path: usize, expected: &[u8]) -> (usize, Vec<Vec<u8>>) {
        let (mut recv, mut sent, mut drops, mut buf) = (Vec::new(), Vec::new(), 0, [0; 65536]);
        for _ in 0..200 {
            for f in emit(&mut self.ahost, &mut self.a, self.time, self.local.ip()) {
                let tcp = segment(&f);
                if !tcp.payload.is_empty() { assert!(tcp.options.timestamps.is_some()); }
                if f.len() > path { drops += 1; } else { feed(&mut self.bhost, &mut self.b, self.time, &f, self.remote.ip()); }
                sent.push(f);
            }
            if let Ok(n) = self.b.read(self.bid, &mut buf) { recv.extend_from_slice(&buf[..n]); }
            for f in emit(&mut self.bhost, &mut self.b, self.time, self.remote.ip()) { feed(&mut self.ahost, &mut self.a, self.time, &f, self.local.ip()); }
            let info = self.a.transport_info(self.aid).unwrap();
            if recv.len() == expected.len() && info.unacked == 0 && info.notsent_bytes == 0 {
                assert_eq!(recv, expected);
                assert!(matches!(self.b.read(self.bid, &mut buf), Err(EndpointError::Connection(Error::WouldBlock))));
                return (drops, sent);
            }
            self.next_timeout();
        }
        panic!("stalled at {}/{}", recv.len(), expected.len());
    }
}

fn seal_ip(p: &mut [u8]) { p[10..12].fill(0); let sum = checksum(&p[..header(p)]); p[10..12].copy_from_slice(&sum.to_be_bytes()); }
fn seal_feedback(p: &mut [u8]) {
    let h = header(p); p[h + 2..h + 4].fill(0);
    let sum = if p[0] >> 4 == 6 {
        ntcp_icmp::icmpv6_checksum(IpMetadata { source: Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).unwrap()).into(), destination: Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap()).into() }, &p[h..]).unwrap()
    } else { seal_ip(p); checksum(&p[h..]) };
    p[h + 2..h + 4].copy_from_slice(&sum.to_be_bytes());
}
fn ptb(f: &[u8], mtu: u32) -> Vec<u8> {
    let ((h, v6), mut p) = ((header(f), f[0] >> 4 == 6), vec![0; 2 * header(f) + 16]);
    p[..h].copy_from_slice(&f[..h]);
    if v6 {
        p[8..24].copy_from_slice(&"2001:db8::fe".parse::<Ipv6Addr>().unwrap().octets());
        p[24..40].copy_from_slice(&f[8..24]); p[4..6].copy_from_slice(&((h + 16) as u16).to_be_bytes()); p[6] = 58;
    } else {
        p[12..16].copy_from_slice(&[192, 0, 2, 254]); p[16..20].copy_from_slice(&f[12..16]);
        let len = p.len() as u16; p[2..4].copy_from_slice(&len.to_be_bytes()); p[9] = 1;
    }
    (p[h], p[h + 1]) = if v6 { (2, 0) } else { (3, 4) };
    p[h + 4..h + 8].copy_from_slice(&mtu.to_be_bytes()); p[h + 8..].copy_from_slice(&f[..h + 8]);
    seal_feedback(&mut p); p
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
        let (orig, path) = (emit(&mut p.ahost, &mut p.a, p.time, p.local.ip()).remove(0), if v6 { 1280 } else { 1006 });
        let report = ptb(&orig, path as u32);
        assert!(orig.len() > path && segment(&orig).options.timestamps.is_some() && ntcp_icmp::decode_icmp(&report).unwrap().outer.source != p.remote.ip());
        feed(&mut p.ahost, &mut p.a, p.time, &report, p.local.ip());
        assert_eq!(p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu, path as u32);
        let (_, repairs) = p.progress(path, &payload);
        assert!(!repairs.is_empty() && repairs.iter().all(|f| f.len() <= path) && repairs.iter().any(|f| segment(f).header.sequence == segment(&orig).header.sequence && f.len() < orig.len()));
        let before = p.a.path_mtu_info(p.aid).unwrap();
        feed(&mut p.ahost, &mut p.a, p.time, &ptb(&orig, if v6 { 1280 } else { 508 }), p.local.ip());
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
        let (orig, path, init_cwnd) = (emit(&mut p.ahost, &mut p.a, p.time, p.local.ip()), if v6 { 1280 } else { 1024 }, p.a.transport_info(p.aid).unwrap().cwnd);
        assert!(orig.iter().any(|f| f.len() > path));
        for count in 1..=3 {
            let backoff = p.a.transport_info(p.aid).unwrap().rto_backoff;
            for _ in 0..16 {
                p.next_timeout();
                if p.a.transport_info(p.aid).unwrap().rto_backoff > backoff { break; }
                emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
            }
            let info = p.a.transport_info(p.aid).unwrap();
            assert!(info.rto_backoff > backoff && info.cwnd == info.mss && info.ssthresh < init_cwnd && p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu == if count < 3 { 1500 } else { path as u32 });
            if count < 3 { assert!(emit(&mut p.ahost, &mut p.a, p.time, p.local.ip()).iter().any(|f| f.len() > path)); }
        }
        let (drops, repairs) = p.progress(path, &payload);
        assert!(drops == 0 && repairs.iter().all(|f| f.len() <= path) && repairs.iter().any(|f| segment(f).header.sequence == segment(&orig[0]).header.sequence));
        p.next_timeout();
        let followup = vec![0x93; 60000];
        p.a.write(p.aid, &followup).unwrap();
        let probes = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
        let mut largest = probes.iter().map(Vec::len).max().unwrap_or(0);
        for f in probes { assert!(segment(&f).options.timestamps.is_some()); feed(&mut p.bhost, &mut p.b, p.time, &f, p.remote.ip()); }
        largest = largest.max(p.progress(MTU, &followup).1.iter().map(Vec::len).max().unwrap_or(0));
        assert!(largest > path && largest <= MTU && p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu > path as u32);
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
        let orig = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip()).remove(0);
        let (h, path) = (header(&orig), if v6 { 1280 } else { 1006 });
        let valid = ptb(&orig, path);
        let mut cases: Vec<(Vec<u8>, IpAddr)> = (0..valid.len()).map(|c| (valid[..c].to_vec(), p.local.ip())).collect();
        let mut bad = valid.clone(); bad[h + 2] ^= 1; cases.push((bad, p.local.ip()));
        for off in [if v6 { 24 } else { 16 }, if v6 { 8 } else { 12 }, h, h + 2] {
            let mut q = orig.clone(); q[off] ^= 1; if !v6 { seal_ip(&mut q); } cases.push((ptb(&q, path), p.local.ip()));
        }
        let mut q = orig.clone(); q[h + 4] ^= 0x80; cases.push((ptb(&q, path), p.local.ip()));
        let stale = segment(&orig).header.sequence.wrapping_sub(1).to_be_bytes();
        for bare in [true, false] {
            let mut q = orig.clone(); q[h + 4..h + 8].copy_from_slice(&stale);
            if bare { let at = if v6 { 4 } else { 2 }; q[at..at + 2].copy_from_slice(&(((if v6 { 0 } else { h }) + 32) as u16).to_be_bytes()); if !v6 { seal_ip(&mut q); } }
            cases.push((ptb(&q, path), p.local.ip()));
        }
        for (off, xor) in [(h + 8, 0x10), (if v6 { 39 } else { 19 }, 1)] { let mut b = valid.clone(); b[off] ^= xor; seal_feedback(&mut b); cases.push((b, p.local.ip())); }
        if !v6 { let mut b = valid.clone(); b[h + 18] ^= 1; seal_feedback(&mut b); cases.push((b, p.local.ip())); }
        let mut b = valid.clone(); (b[h], b[h + 1]) = (if v6 { 1 } else { 11 }, 0); seal_feedback(&mut b); cases.push((b, p.local.ip()));
        for mtu in [1500, 2000] { cases.push((ptb(&orig, mtu), p.local.ip())); }
        if v6 { cases.push((ptb(&orig, 1279), p.local.ip())); }
        cases.extend([(valid.clone(), p.remote.ip()), (valid, addresses(!v6).0.ip())]);
        let snap = (p.a.path_mtu_info(p.aid).unwrap(), p.a.transport_info(p.aid).unwrap(), p.a.buffer_bytes(), p.a.next_deadline());
        for (rep, cfg_ip) in cases {
            feed(&mut p.ahost, &mut p.a, p.time, &rep, cfg_ip);
            assert_eq!((p.a.path_mtu_info(p.aid).unwrap(), p.a.transport_info(p.aid).unwrap(), p.a.buffer_bytes(), p.a.next_deadline()), snap);
            let (mut emp, mut eh) = endpoint(p.local.ip(), true);
            let res = emp.buffer_bytes(); emp.listen(p.local, 1).unwrap();
            feed(&mut eh, &mut emp, p.time, &rep, cfg_ip);
            assert!(emp.buffer_bytes() == res && emp.connection_id(Tuple { local: p.local, remote: p.remote }).is_none() && emit(&mut eh, &mut emp, p.time, p.local.ip()).is_empty());
        }
        feed(&mut p.ahost, &mut p.a, p.time, &ptb(&orig, path), p.local.ip());
        assert_eq!(p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu, path);
        for bump_len in [false, true] {
            let mut p = Pair::new(v6, true); p.a.write(p.aid, &[0x5a; 12000]).unwrap();
            let mut q = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip()).remove(0);
            if bump_len { let at = if v6 { 4 } else { 2 }; let sz = u16::from_be_bytes([q[at], q[at + 1]]) + 1; q[at..at + 2].copy_from_slice(&sz.to_be_bytes()); if !v6 { seal_ip(&mut q); } }
            else { let seq = u32::from_be_bytes(q[h + 4..h + 8].try_into().unwrap()).wrapping_add(1); q[h + 4..h + 8].copy_from_slice(&seq.to_be_bytes()); }
            feed(&mut p.ahost, &mut p.a, p.time, &ptb(&q, path), p.local.ip());
            assert_eq!(p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu, path);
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
        let (first_len, h, path) = (if v6 { 1428 } else { 1448 }, if v6 { IPV6_HEADER } else { IP_HEADER }, if v6 { 1280 } else { 1006 });
        let payload = vec![0x6d; first_len + 12000];
        p.a.write(p.aid, &payload[..first_len]).unwrap();
        let submitted = emit(&mut p.ahost, &mut p.a, p.time, p.local.ip());
        assert_eq!((submitted.len(), submitted[0].len()), (1, MTU));
        p.a.write(p.aid, &payload[first_len..]).unwrap();
        let (mut backend, mut output, mut pending) = (Backend { blocked: true, ..Default::default() }, [0; MTU], None);
        transmit_frames(&mut p.ahost, &mut p.a, p.time, &mut output, &mut pending, h, &mut Sample(0), &mut backend).unwrap();
        let (selected, attempt) = (output[..pending.as_ref().unwrap().len].to_vec(), pending.as_ref().unwrap().attempt);
        assert!(selected.len() > path);
        let report = ptb(&submitted[0], path as u32);
        for _ in 0..BUDGET { feed(&mut p.ahost, &mut p.a, p.time, &report, p.local.ip()); }
        assert!(!p.ahost.can_receive() && p.ahost.received.len() == BUDGET && p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu == 1500);
        let transport = p.a.transport_info(p.aid).unwrap();
        for _ in 0..3 {
            p.ahost.replay(&mut p.a, p.time).unwrap();
            transmit_frames(&mut p.ahost, &mut p.a, p.time, &mut output, &mut pending, h, &mut Sample(0), &mut backend).unwrap();
            assert_eq!((pending.as_ref().unwrap().attempt, &output[..pending.as_ref().unwrap().len], p.a.transport_info(p.aid).unwrap(), backend.frames.is_empty()), (attempt, &selected[..], transport, true));
        }
        backend.blocked = false;
        transmit_frames(&mut p.ahost, &mut p.a, p.time, &mut output, &mut pending, h, &mut Sample(0), &mut backend).unwrap();
        assert!(pending.is_none() && p.ahost.can_receive() && p.ahost.received.is_empty());
        assert_eq!((&backend.frames[0], backend.frames.iter().filter(|f| **f == selected).count(), p.a.path_mtu_info(p.aid).unwrap().unwrap().current_mtu), (&selected, 1, path as u32));
        for f in &backend.frames[1..] { assert!(f.len() <= path); segment(f); feed(&mut p.bhost, &mut p.b, p.time, f, p.remote.ip()); }
        p.progress(path, &payload);
    }
}
