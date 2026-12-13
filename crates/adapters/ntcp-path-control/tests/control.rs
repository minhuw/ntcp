// Control server and ntcp-pathctl: utility process round trips against a live
// Host, negative protocol/socket checks, SO_PEERCRED allow-listing, and bounded
// slot / deadline enforcement.

use ntcp::{
    ActiveOpenOptions, ConnectionConfig, Endpoint, EndpointConfig, ManagedOpenOptions,
    OutgoingIpv4Options, PmtudConfig,
};
use ntcp_host::path::{self, ContextId, ForwarderId, InterfaceKey, ScopedAddress};
use ntcp_host::{Forwarding, Host, Ipv4Receive, Ipv6Receive, ReceiveCapabilities};
use ntcp_path_control::client::Client;
use ntcp_path_control::protocol::{self, LENGTH_PREFIX, Policy, Request, Status};
use ntcp_path_control::server::{FRAME_SECONDS, IDLE_SECONDS, SLOTS};
use ntcp_path_control::{ControlConfig, Server};
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

const SECOND: u64 = 1_000_000;

struct Side { host: Host, endpoint: Endpoint }

fn side(v6: bool) -> Side {
    let (local, remote): (SocketAddr, SocketAddr) = if v6 {
        ("[2001:db8::1]:1000".parse().unwrap(), "[2001:db8::2]:8080".parse().unwrap())
    } else {
        ("192.0.2.1:1000".parse().unwrap(), "192.0.2.2:8080".parse().unwrap())
    };
    let cfg = EndpointConfig {
        max_connections: 2, max_listeners: 2,
        connection: ConnectionConfig {
            mss: 1460, send_capacity: 65536, receive_capacity: 65536,
            timestamps: true, pmtud: Some(PmtudConfig::new(1500)), ..ConnectionConfig::default()
        }, ..EndpointConfig::default()
    };
    let (paths, limits) = ntcp_host::managed_limits(&cfg, 1, 1, 1, 4, 1).unwrap();
    let mut host = Host::new(ContextId::new(77), paths, limits, cfg.connection.timebase, [1; 16]).unwrap();
    let ctx = host.register_link(
        InterfaceKey(1), 1500,
        ReceiveCapabilities {
            max_ip_packet: 65575, ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false },
            ipv6: Ipv6Receive::BaseHeader, gro: false,
        }, Forwarding::Forwarder(ForwarderId(9)),
    ).unwrap();
    host.register_source(ScopedAddress::new(local.ip(), None).unwrap(), ctx.link()).unwrap();
    host.add_route(path::Route {
        destination: path::IpPrefix::new(if v6 { "::" } else { "0.0.0.0" }.parse().unwrap(), 0).unwrap(),
        source: None, dscp: None, link: ctx.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0,
    }).unwrap();
    let mut endpoint = Endpoint::new(cfg.clone(), [7; 32], 0, move |req| match req {
        ntcp::AddressValidation::Bind { local: a } | ntcp::AddressValidation::Open { local: a, .. } => a == local.ip(),
        ntcp::AddressValidation::Incoming { destination, .. } => destination == local.ip(),
        ntcp::AddressValidation::Route { source, .. } => source == local.ip(),
    }).unwrap();
    host.attach(&mut endpoint).unwrap();
    endpoint.enable_output_reservations_with_capacity(1).unwrap();
    endpoint.connect_with_path_provider(0, local, remote, ManagedOpenOptions {
        transport: ActiveOpenOptions::from(&cfg.connection), dscp: 0,
        ipv4_options: OutgoingIpv4Options::default(), registration: None, receive_authority: None,
    }, &mut host).unwrap();
    Side { host, endpoint }
}

struct PrivateDir(PathBuf);
impl std::ops::Deref for PrivateDir { type Target = Path; fn deref(&self) -> &Path { &self.0 } }
impl Drop for PrivateDir {
    fn drop(&mut self) {
        if std::thread::panicking() { eprintln!("kept {}", self.0.display()); }
        else { std::fs::remove_dir_all(&self.0).unwrap(); }
    }
}

fn private_dir(name: &str) -> PrivateDir {
    let dir = std::env::temp_dir().join(format!("ntcp-pathctl-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    PrivateDir(dir)
}

struct Harness { _dir: PrivateDir, side: Side, server: Server, socket: PathBuf }

impl Harness {
    fn new(v6: bool, allow_uids: Vec<u32>, name: &str) -> Self {
        let mut side = side(v6);
        let dir = private_dir(name);
        let socket = dir.join("control");
        let cap = side.host.administration();
        let server = Server::bind(&ControlConfig { socket: socket.clone(), allow_uids }, cap, side.endpoint.caller_timebase()).unwrap();
        Self { _dir: dir, side, server, socket }
    }
    fn tick(&mut self, now: u64) { self.server.service(&mut self.side.host, &mut self.side.endpoint, now); }
    fn ctl(&mut self, args: &[&str]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ntcp-pathctl"))
            .arg(&self.socket).args(args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        let mut out_pipe = child.stdout.take().unwrap();
        let mut err_pipe = child.stderr.take().unwrap();
        let out_reader = std::thread::spawn(move || { let mut buf = Vec::new(); out_pipe.read_to_end(&mut buf).unwrap(); buf });
        let err_reader = std::thread::spawn(move || { let mut buf = Vec::new(); err_pipe.read_to_end(&mut buf).unwrap(); buf });
        let start = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() { break status; }
            assert!(start.elapsed() < Duration::from_secs(20), "pathctl hung");
            self.tick(0);
            std::thread::sleep(Duration::from_millis(1));
        };
        Output { status, stdout: out_reader.join().unwrap(), stderr: err_reader.join().unwrap() }
    }
    fn ok(&mut self, args: &[&str]) -> String {
        let out = self.ctl(args);
        assert!(out.status.success(), "pathctl failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
    fn err(&mut self, args: &[&str]) -> (Option<i32>, String) {
        let out = self.ctl(args);
        (out.status.code(), String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
    fn raw(&mut self, s: &mut UnixStream, frame: &[u8], now: u64) -> Option<(Status, String)> {
        s.write_all(frame).unwrap();
        for _ in 0..4 { self.tick(now); }
        read_reply(s)
    }
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    line.trim().split(' ').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("{key} missing in {line}"))
}

fn read_reply(s: &mut UnixStream) -> Option<(Status, String)> {
    let mut prefix = [0u8; LENGTH_PREFIX];
    s.read_exact(&mut prefix).ok()?;
    let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
    s.read_exact(&mut body).ok()?;
    let r = protocol::decode_response(&body).unwrap();
    Some((r.status, r.body))
}

fn connect(socket: &Path) -> UnixStream {
    let s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

fn closed(s: &mut UnixStream) -> bool {
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) { Ok(0) => return true, Ok(_) => continue, Err(e) => return e.kind() == ErrorKind::ConnectionReset }
    }
}

fn framed(body: &[u8]) -> Vec<u8> {
    let mut f = (body.len() as u32).to_be_bytes().to_vec(); f.extend_from_slice(body); f
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
//= reason=The ntcp-pathctl utility's estimate command (or set with estimate=OCTETS) sets or clears the owner's administrative PMTU estimate on a forwarding route, applied to every path resolved through it now and after idle eviction and reacquisition, or on an exact resolved path, under compare-and-set generations, bounded by the first hop and the family minimum; simultaneous route and path values intersect. The ntcp-pathctl utility (crates/adapters/ntcp-path-control, src/bin/ntcp-pathctl.rs) talks to an opt-in local control server that the native runtime (control.socket, control.allow_uids, separate from route.*) and tun_echo (NTCP_CONTROL_SOCKET) serve on their owner loops: an absolute-pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized by the kernel's SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with bounded frames, pages, peer slots and deadlines and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing. The server acts through the Host-instance-bound Administration capability (Host::administration), and every route or path policy change is one serialized Host::admin_apply transaction that validates every affected TCP binding read-only, failing with nothing changed, and then applies the policy to the existing users of each affected path at once; future users are created under it. The value is compared with the path's accepted network estimate, never with an earlier administrative request or a transport-clipped size: a lower value lowers the accepted estimate at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same transaction and caps search and confirmed growth while set; an identical value is a no-op; a higher value is cached as the administrative estimate and changes no accepted estimate, hold, search bound or current size: it caps TCP PLPMTUD and the Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it, so the route's PMTU grows to it only through an acknowledged or echoed unfragmented probe (PathService::confirm_delivery), and a failed targeted probe is not reopened; reacquisition through the route never promotes a deferred upward value. Clearing removes the cap and keeps every hold. Queries report the cached administrative estimate, the accepted estimate with its provenance and each client's usable size and transport ceilings separately. On a discovery-disabled IPv4 route the value is the RFC 1122 section 3.3.3 sending limit (actual knowledge, never above the accepted estimate). Endpoint::set_destination_route, set_route_mtu and lower_mss remain separate transport ceilings. Tests: ntcp-host src/tests/admin.rs (both families, deterministic caller time: downward fanout and hold arithmetic, equal no-op, an upward value deferred through the hold and then grown by a targeted probe exactly to the value, a failed targeted probe not reopened) and ipv4_policy.rs (a disabled route with a value sends at most it), ntcp-path tests/administration.rs (route and path precedence, eviction and reacquisition without promotion, single and bulk replacement) and the utility round trips in ntcp-path-control tests/control.rs; the integration/rfc_host admin case shows a downward set shrinking tun_echo's packets at once, an upward value recorded while the accepted estimate and packet sizes stay unchanged, and a disabled IPv4 path with a value of 1000 sending at most 1000 octets.
//# - Change the PMTU value associated with a given route.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The ntcp-pathctl system utility provides both per-path controls of 8201-080/081 for IPv6 paths and for the forwarding routes they resolve through: discovery disable and enable and administrative PMTU estimate set and clear on a route or an exact resolved path under compare-and-set generations, with paginated route and path queries (the cached administrative estimate, the accepted network estimate with provenance, the shared packet budget, holds, revisions and each client's usable size, transport ceilings and deferred growth with its reason), the IPv4 plateau table and search aging. The ntcp-pathctl utility (crates/adapters/ntcp-path-control, src/bin/ntcp-pathctl.rs) talks to an opt-in local control server that the native runtime (control.socket, control.allow_uids, separate from route.*) and tun_echo (NTCP_CONTROL_SOCKET) serve on their owner loops: an absolute-pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized by the kernel's SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with bounded frames, pages, peer slots and deadlines and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing. The server acts through the Host-instance-bound Administration capability (Host::administration), and every route or path policy change is one serialized Host::admin_apply transaction that validates every affected TCP binding read-only, failing with nothing changed, and then applies the policy to the existing users of each affected path at once; future users are created under it. Tests: real utility process round trips in both families with every negative case (ntcp-path-control tests/control.rs, the native runtime and tun_echo control tests); the integration/rfc_host admin and native-admin cases run ntcp-pathctl as a separate process against live tun_echo and the native runtime harness during IPv6 traffic, refusing a stale compare-and-set with nothing changed.
//# It is suggested that an implementation provides a way for a system utility program to:
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The ntcp-pathctl utility's disable command (or set with disable) sets the owner's discovery-disable flag on an exact resolved path or on a forwarding route, which applies to every path resolved through it now and later (a route disable dominates a path enable; clearing a path policy reveals the route policy); enable clears it. The ntcp-pathctl utility (crates/adapters/ntcp-path-control, src/bin/ntcp-pathctl.rs) talks to an opt-in local control server that the native runtime (control.socket, control.allow_uids, separate from route.*) and tun_echo (NTCP_CONTROL_SOCKET) serve on their owner loops: an absolute-pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized by the kernel's SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with bounded frames, pages, peer slots and deadlines and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing. The server acts through the Host-instance-bound Administration capability (Host::administration), and every route or path policy change is one serialized Host::admin_apply transaction that validates every affected TCP binding read-only, failing with nothing changed, and then applies the policy to the existing users of each affected path at once; future users are created under it. Host::admin_apply enforces the flag on the existing and future users of the path without rewriting any connection's creation configuration: no TCP PLPMTUD probe, Echo adjunct probe or UDP Probe-mode datagram (refused with DiscoveryDisabled) is sent there; TCP stops every size-search change (probe success, implicit growth, isolated-loss narrowing, verification and black-hole fallback) while loss recovery continues; outstanding TCP and adjunct size results selected under the previous policy publish nothing, including a probe acknowledged after the disable; and the path's IPv6 packet budget becomes the minimum link MTU (8201-082). Clearing restores each client's own configuration without fabricated size proof. Tests: ntcp-host src/tests/admin.rs (existing and future TCP capped at 1280, control and GSO segments, a probe submitted before the disable publishing nothing, policy-revision invalidation), adjunct.rs discovery_disable_stops_the_adjunct, emitter.rs discovery_disable_caps_ipv6_flows_at_1280_and_refuses_probes and the utility round trips in ntcp-path-control tests/control.rs; the integration/rfc_host admin and native-admin cases capture IPv6 output at most 1280 octets after ntcp-pathctl disables discovery during live traffic, with stream and datagram hashes intact and a neighbor destination keeping 1500-octet packets, and full size after enable. Re-enabling restores probing without stale size proof (integration/rfc_host admin reenable case, both families, tun_echo's Host Echo adjunct, no fragmented traffic before the disable): while the path is disabled its fragmented UDP replies create adjunct demand, yet no Echo Request leaves toward it; right after ntcp-pathctl re-enables discovery, and before any adjunct reply, the utility reports the accepted estimate with its provenance and the adjunct's usable size at their pre-disable values, so the deliveries made while disabled proved nothing; then an unfragmented Echo Request above the connectionless effective size leaves, and after its real Echo Reply only the adjunct's usable size grows (PathService answers NotLarger on the unlearned path).
//# - Specify that Path MTU Discovery not be done on a given path.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The ntcp-pathctl utility's estimate command (or set with estimate=OCTETS) sets or clears the owner's administrative PMTU estimate on an exact resolved path or a forwarding route under compare-and-set generations, bounded by the first hop and the family minimum. The ntcp-pathctl utility (crates/adapters/ntcp-path-control, src/bin/ntcp-pathctl.rs) talks to an opt-in local control server that the native runtime (control.socket, control.allow_uids, separate from route.*) and tun_echo (NTCP_CONTROL_SOCKET) serve on their owner loops: an absolute-pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized by the kernel's SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with bounded frames, pages, peer slots and deadlines and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing. The server acts through the Host-instance-bound Administration capability (Host::administration), and every route or path policy change is one serialized Host::admin_apply transaction that validates every affected TCP binding read-only, failing with nothing changed, and then applies the policy to the existing users of each affected path at once; future users are created under it. The value is compared with the path's accepted network estimate, never with an earlier administrative request or a transport-clipped size: a lower value lowers the accepted estimate at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same transaction and caps search and confirmed growth while set; an identical value is a no-op; a higher value is cached as the administrative estimate and changes no accepted estimate, hold, search bound or current size: it caps TCP PLPMTUD and the Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it, so the path's PMTU grows to it only through an acknowledged or echoed unfragmented probe (PathService::confirm_delivery), and a failed targeted probe is not reopened. Clearing removes the cap and keeps every hold. Queries report the cached administrative estimate, the accepted estimate with its provenance and each client's usable size and transport ceilings separately. On a discovery-disabled IPv6 path the 1280-octet budget applies whatever the value (8201-082); a larger value stays cached. Tests: ntcp-host src/tests/admin.rs (both families, deterministic caller time: downward fanout and hold arithmetic, equal no-op, an upward value deferred through the hold and then grown by a targeted probe exactly to the value, a failed targeted probe not reopened), ntcp-path tests/administration.rs (route and path precedence, idle eviction without promotion, replacement) and the utility round trips in ntcp-path-control tests/control.rs; the integration/rfc_host admin case shows a downward set shrinking IPv6 packets at once and an upward set growing nothing.
//# - Change the PMTU value associated with a given path.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
//= reason=Introduces the per-route administrative controls in 1191-091/092, which the ntcp-pathctl system utility now provides. T13 supplies the mechanisms those controls build on: the Host IdentifierAllocator (every non-atomic IPv4 datagram the Host originates, fragmented or DF-clear, carries a leased Identification), the fragmenting datagram emitter and Host UDP Probe mode; it adds no administrative control. The administrative model exists: PathService stores owner policy (discovery disable and an administrative PMTU estimate) per forwarding route and per exact resolved path under compare-and-set generations and keeps a route's administrative restriction (the lowest value its estimate imposed on a path) across idle path eviction and upward sets until the route's estimate is cleared, and its outstanding administrative hold across clears as well, and installs later paths of the route under them, so reacquisition never promotes a deferred upward value; Host::administration issues a Host-instance-bound capability for query (the administrative estimate, the accepted network estimate with its provenance, each client's usable size, TCP transport ceilings, and the TCP and Echo adjunct search diagnostic), read-only candidate validation and apply. Each estimate operation compares with the path's accepted network estimate: a downward value lowers it at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same administration transaction and caps the search and confirmed growth while set; an equal value is a no-op; an upward value changes no accepted estimate, hold, search lower bound, current size or confirmed bound and defines a search transition: it caps TCP PLPMTUD and the Host Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it (clipped by the first-hop, transport and negative-evidence bounds; the deferral or clip is reported), so the accepted estimate grows only through an acknowledged or echoed unfragmented probe and PathService::confirm_delivery, and a failed targeted probe is not reopened by later revisions; clearing removes the cap for live and later paths and keeps every hold, while a live path incarnation keeps the accepted estimate a restriction lowered (no older larger value is restored), which relaxes only through confirmed delivery there. Size proof follows the final submitted bytes: a TCP record raises max_acked or search_low or reaches confirm_delivery only when its submitted packet was unfragmentable (IPv4 DF set, certified from Host::submit's physical receipt for managed output), so DF-clear IP_PMTUDISC_DONT output proves no size. Every change is one serialized Host::admin_apply transaction: it validates read-only every TCP binding on each affected path (complete option-bearing headers plus one payload octet), failing with nothing changed, then stores the policy and applies each binding's new snapshot, each UDP flow's change notification and the Echo adjunct state at once; best-effort output never blocks a change: a held stateless output lease is revalidated by the submission barrier and a queued ICMP message is sized at emission, exactly as after a trusted PTB decrease (one that no longer fits is refused or counted unsent), so a remote peer cannot hold the owner's restriction off; the IPv4 plateau table and RFC 4821 search aging (existing TCP connections at once, future ones before their first output) are administered through the same capability. The discovery-disable flag is enforced on existing and future users: no TCP PLPMTUD probe, Echo adjunct probe or UDP Probe-mode datagram (refused with DiscoveryDisabled) leaves a flagged path and the submission barrier refuses any packet above its ordinary budget; TCP stops size-search changes (probe success, implicit growth, isolated-loss narrowing, verification and black-hole fallback) while loss recovery continues; each change invalidates outstanding TCP and adjunct size results selected under the previous policy; and on IPv6 the path's packet budget is at most 1280 octets, which every physical packet of existing and newly created users obeys (Host tests: TCP output and retransmissions, SYN, SYN-ACK, FIN and RST control segments and stateless resets, each physical software-GSO segment of an aggregate held across the disable and of new aggregates, UDP Refuse and Fragment, and Echo replies). On IPv4 the flag leaves DF clear on the packets of the route or path whatever the upper layer requests (RFC 1191 section 6.6, the user's recorded decision B): TCP segments including control segments and connections created with PLPMTUD, whole UDP datagrams of Host::udp_send and Host::udp_send_datagram and Host source fragments of UDP Fragment mode and Echo replies (MF, offsets and the datagram's one Identification kept, every rewritten header checksum recomputed), each DF-clear datagram carrying an Identification leased from the Host allocator (the RFC 6864 ceiling holds output instead of reusing a value); its sending limit is the RFC 1122 section 3.3.3 EMTU_S: the owner's administrative value when set (never above the accepted estimate), otherwise at most 576 octets through a gateway or forwarder and the accepted estimate within the link MTU on-link, the packet budget existing and future TCP, UDP Refuse and Fragment, Echo replies and udp_datagram_limits use. The TCP submission barrier (Host::submit) refuses a DF-set IPv4 packet on such a path; Host::clears_dont_fragment and Host::lease_df_clear apply the rewrite at each physical submission in the native runtime (a route disable dominates the socket's IP_MTU_DISCOVER) and tun_echo, and DF-clear deliveries prove no size (Host tests in ntcp-host src/tests/ipv4_policy.rs, PathService tests of the on-link, gateway and forwarder limits). T12 stage 6 adds the system utility: the ntcp-path-control crate's opt-in local control socket (an absolute pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized on the accepted descriptor by its kernel SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with fixed-width fields, frame and page bounds derived from the largest encoded messages, bounded peer slots, per-pass work, frame-completion, reply-drain and idle deadlines, and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing), served from the owner loop of the native runtime (control.socket, control.allow_uids, separate from route.*; native descriptors and direct system calls on the owner thread, before the held-output early continue) and of tun_echo (NTCP_CONTROL_SOCKET), through the Host-bound administration capability, and the ntcp-pathctl utility: paginated route and path queries carrying a listing revision (generations, policy, the cached administrative estimate, the accepted estimate with provenance, the shared packet budget, holds and revisions, and per client the usable size, transport ceilings and deferred growth with its reason), discovery disable and enable and administrative estimate set and clear on a route or an exact path under compare-and-set generations, the IPv4 plateau table and search aging (real utility process round trips in ntcp-path-control tests/control.rs, the native runtime and tun_echo tests). Namespace evidence (integration/rfc_host admin and native-admin cases, both families): separate ntcp-pathctl processes query, refuse a stale compare-and-set with nothing changed, and set route and path policy against live tun_echo and the native runtime harness while they carry TCP and UDP traffic, with the effect captured on the wire. Host::udp_send, the T9 whole-datagram API that tun_echo's Refuse-mode UDP echo replies use, leaves its IPv4 datagrams on such a route DF clear with a leased Identification as well, holding a datagram on identifier backpressure (UdpSendError::Backpressure) and refusing one above the sending limit with its payload limit (ntcp-host test disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams); the integration/rfc_host admin refuse case captures tun_echo's Refuse-mode replies after ntcp-pathctl disables discovery on its IPv4 path: DF clear, distinct nonzero Identifications and at most 576 octets, a larger reply refused locally with the 548-octet payload limit, while the neighbor destination keeps DF and re-enabling restores it. Route isolation of the IPv4 policy is shown in-process: ntcp-host test disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments disables one of two routes sharing a link and next hop, whose fragments leave DF clear while the other route keeps DF on its fragments; on the wire, the integration/rfc_host icmp route-isolation case gives the datagram_drive Host a second route (the same link and Forwarder next hop, selected by DSCP): after the owner disables discovery on its default route, that route's source fragments leave DF clear with one nonzero leased Identification per datagram and at most 576 octets, while the neighboring enabled route keeps DF on its fragments and the peer reassembles both.
//# We suggest that an implementation provide a way for a system utility program to:
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
//= reason=PMTUD is configured per connection at creation; the owner's per-route and per-path discovery-disable flag is enforced through Host::administration (on IPv4 by leaving DF clear under the RFC 1122 sending limit) and set by the ntcp-pathctl utility. T13 supplies the mechanisms those controls build on: the Host IdentifierAllocator (every non-atomic IPv4 datagram the Host originates, fragmented or DF-clear, carries a leased Identification), the fragmenting datagram emitter and Host UDP Probe mode; it adds no administrative control. The administrative model exists: PathService stores owner policy (discovery disable and an administrative PMTU estimate) per forwarding route and per exact resolved path under compare-and-set generations and keeps a route's administrative restriction (the lowest value its estimate imposed on a path) across idle path eviction and upward sets until the route's estimate is cleared, and its outstanding administrative hold across clears as well, and installs later paths of the route under them, so reacquisition never promotes a deferred upward value; Host::administration issues a Host-instance-bound capability for query (the administrative estimate, the accepted network estimate with its provenance, each client's usable size, TCP transport ceilings, and the TCP and Echo adjunct search diagnostic), read-only candidate validation and apply. Each estimate operation compares with the path's accepted network estimate: a downward value lowers it at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same administration transaction and caps the search and confirmed growth while set; an equal value is a no-op; an upward value changes no accepted estimate, hold, search lower bound, current size or confirmed bound and defines a search transition: it caps TCP PLPMTUD and the Host Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it (clipped by the first-hop, transport and negative-evidence bounds; the deferral or clip is reported), so the accepted estimate grows only through an acknowledged or echoed unfragmented probe and PathService::confirm_delivery, and a failed targeted probe is not reopened by later revisions; clearing removes the cap for live and later paths and keeps every hold, while a live path incarnation keeps the accepted estimate a restriction lowered (no older larger value is restored), which relaxes only through confirmed delivery there. Size proof follows the final submitted bytes: a TCP record raises max_acked or search_low or reaches confirm_delivery only when its submitted packet was unfragmentable (IPv4 DF set, certified from Host::submit's physical receipt for managed output), so DF-clear IP_PMTUDISC_DONT output proves no size. Every change is one serialized Host::admin_apply transaction: it validates read-only every TCP binding on each affected path (complete option-bearing headers plus one payload octet), failing with nothing changed, then stores the policy and applies each binding's new snapshot, each UDP flow's change notification and the Echo adjunct state at once; best-effort output never blocks a change: a held stateless output lease is revalidated by the submission barrier and a queued ICMP message is sized at emission, exactly as after a trusted PTB decrease (one that no longer fits is refused or counted unsent), so a remote peer cannot hold the owner's restriction off; the IPv4 plateau table and RFC 4821 search aging (existing TCP connections at once, future ones before their first output) are administered through the same capability. The discovery-disable flag is enforced on existing and future users: no TCP PLPMTUD probe, Echo adjunct probe or UDP Probe-mode datagram (refused with DiscoveryDisabled) leaves a flagged path and the submission barrier refuses any packet above its ordinary budget; TCP stops size-search changes (probe success, implicit growth, isolated-loss narrowing, verification and black-hole fallback) while loss recovery continues; each change invalidates outstanding TCP and adjunct size results selected under the previous policy; and on IPv6 the path's packet budget is at most 1280 octets, which every physical packet of existing and newly created users obeys (Host tests: TCP output and retransmissions, SYN, SYN-ACK, FIN and RST control segments and stateless resets, each physical software-GSO segment of an aggregate held across the disable and of new aggregates, UDP Refuse and Fragment, and Echo replies). On IPv4 the flag leaves DF clear on the packets of the route or path whatever the upper layer requests (RFC 1191 section 6.6, the user's recorded decision B): TCP segments including control segments and connections created with PLPMTUD, whole UDP datagrams of Host::udp_send and Host::udp_send_datagram and Host source fragments of UDP Fragment mode and Echo replies (MF, offsets and the datagram's one Identification kept, every rewritten header checksum recomputed), each DF-clear datagram carrying an Identification leased from the Host allocator (the RFC 6864 ceiling holds output instead of reusing a value); its sending limit is the RFC 1122 section 3.3.3 EMTU_S: the owner's administrative value when set (never above the accepted estimate), otherwise at most 576 octets through a gateway or forwarder and the accepted estimate within the link MTU on-link, the packet budget existing and future TCP, UDP Refuse and Fragment, Echo replies and udp_datagram_limits use. The TCP submission barrier (Host::submit) refuses a DF-set IPv4 packet on such a path; Host::clears_dont_fragment and Host::lease_df_clear apply the rewrite at each physical submission in the native runtime (a route disable dominates the socket's IP_MTU_DISCOVER) and tun_echo, and DF-clear deliveries prove no size (Host tests in ntcp-host src/tests/ipv4_policy.rs, PathService tests of the on-link, gateway and forwarder limits). T12 stage 6 adds the system utility: the ntcp-path-control crate's opt-in local control socket (an absolute pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized on the accepted descriptor by its kernel SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with fixed-width fields, frame and page bounds derived from the largest encoded messages, bounded peer slots, per-pass work, frame-completion, reply-drain and idle deadlines, and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing), served from the owner loop of the native runtime (control.socket, control.allow_uids, separate from route.*; native descriptors and direct system calls on the owner thread, before the held-output early continue) and of tun_echo (NTCP_CONTROL_SOCKET), through the Host-bound administration capability, and the ntcp-pathctl utility: paginated route and path queries carrying a listing revision (generations, policy, the cached administrative estimate, the accepted estimate with provenance, the shared packet budget, holds and revisions, and per client the usable size, transport ceilings and deferred growth with its reason), discovery disable and enable and administrative estimate set and clear on a route or an exact path under compare-and-set generations, the IPv4 plateau table and search aging (real utility process round trips in ntcp-path-control tests/control.rs, the native runtime and tun_echo tests). Namespace evidence (integration/rfc_host admin and native-admin cases, both families): after a discovery disable set with ntcp-pathctl, captured IPv6 packets of existing and new TCP connections and UDP replies are at most 1280 octets and IPv4 packets carry DF clear with a distinct leased Identification within the 576-octet Forwarder limit, with stream and datagram hashes intact and a neighbor destination unaffected; re-enabling restores DF and the full size. Host::udp_send, the T9 whole-datagram API that tun_echo's Refuse-mode UDP echo replies use, leaves its IPv4 datagrams on such a route DF clear with a leased Identification as well, holding a datagram on identifier backpressure (UdpSendError::Backpressure) and refusing one above the sending limit with its payload limit (ntcp-host test disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams); the integration/rfc_host admin refuse case captures tun_echo's Refuse-mode replies after ntcp-pathctl disables discovery on its IPv4 path: DF clear, distinct nonzero Identifications and at most 576 octets, a larger reply refused locally with the 548-octet payload limit, while the neighbor destination keeps DF and re-enabling restores it. Route isolation of the IPv4 policy is shown in-process: ntcp-host test disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments disables one of two routes sharing a link and next hop, whose fragments leave DF clear while the other route keeps DF on its fragments; on the wire, the integration/rfc_host icmp route-isolation case gives the datagram_drive Host a second route (the same link and Forwarder next hop, selected by DSCP): after the owner disables discovery on its default route, that route's source fragments leave DF clear with one nonzero leased Identification per datagram and at most 576 octets, while the neighboring enabled route keeps DF on its fragments and the peer reassembles both. Re-enabling restores probing without stale size proof (integration/rfc_host admin reenable case, both families, tun_echo's Host Echo adjunct, no fragmented traffic before the disable): while the path is disabled its fragmented UDP replies create adjunct demand, yet no Echo Request leaves toward it; right after ntcp-pathctl re-enables discovery, and before any adjunct reply, the utility reports the accepted estimate with its provenance and the adjunct's usable size at their pre-disable values, so the DF-clear TCP and fragment deliveries made while disabled proved nothing; then an unfragmented Echo Request with DF set, above the connectionless effective size, leaves, and after its real Echo Reply only the adjunct's usable size grows (PathService answers NotLarger on the unlearned path).
//# - Specify that PMTU Discovery not be done on a given route.
fn utility_process_round_trips_both_families() {
    for v6 in [false, true] {
        let mut h = Harness::new(v6, Vec::new(), if v6 { "rt6" } else { "rt4" });
        assert_eq!(std::fs::symlink_metadata(&h.socket).unwrap().permissions().mode() & 0o777, 0o600);

        let route = h.ok(&["routes"]).lines().next().unwrap().to_string();
        let token = field(&route, "token").to_string();
        assert_eq!((field(&route, "generation"), field(&route, "disabled")), ("0", "0"));
        assert_eq!(h.ok(&["select", if v6 { "::/0" } else { "0.0.0.0/0" }]).trim(), format!("route token={token}"));

        let path = h.ok(&["paths"]).lines().next().unwrap().to_string();
        assert_eq!((field(&path, "route"), field(&path, "next_hop"), field(&path, "budget"),
            field(&path, "accepted"), field(&path, "administrative_estimate")),
            (token.as_str(), "forwarder:9", "1500", "1500:unlearned", "-"));
        let path_token = field(&path, "token").to_string();
        assert!(h.ok(&["clients", &path_token]).lines().any(|l| field(l, "kind") == "tcp"));

        assert_eq!(h.ok(&["disable", "route", &token]).trim(), "applied generation=1 affected_paths=1");
        let path = h.ok(&["paths"]);
        assert_eq!((field(&path, "effective_disabled"), field(&path, "budget")), ("route", if v6 { "1280" } else { "576" }));
        let cap = h.side.host.administration();
        assert!(h.side.host.admin_paths(&cap).unwrap().next().unwrap().snapshot.discovery_disabled());

        assert!(h.ok(&["estimate", "route", &token, "1400"]).starts_with("applied generation=2"));
        let path = h.ok(&["paths"]);
        assert_eq!((field(&path, "administrative_estimate"), field(&path, "accepted"), field(&path, "learned"),
            field(&path, "retry_not_before"), field(&path, "budget")),
            ("1400:route", "1400:learned", "1400", "600000000", if v6 { "1280" } else { "1400" }));

        assert_eq!(h.err(&["set", "route", &token, "1"]), (Some(1), "status=stale".into()));
        let route = h.ok(&["routes"]);
        assert_eq!((field(&route, "generation"), field(&route, "disabled"), field(&route, "estimate")), ("2", "1", "1400"));

        assert!(h.ok(&["set", "route", &token, "2"]).starts_with("applied generation=3"));
        let path = h.ok(&["paths"]);
        assert_eq!((field(&path, "effective_disabled"), field(&path, "budget"), field(&path, "administrative_estimate")), ("-", "1400", "-"));

        assert!(h.ok(&["disable", "path", &path_token]).starts_with("applied"));
        assert_eq!(field(&h.ok(&["paths"]), "effective_disabled"), "path");

        assert_eq!(h.ok(&["plateaus"]).trim(), "plateaus=65535,9001,8896,8500,1500,1492,1460,576,68");
        h.ok(&["plateaus", "1500", "1006", "576", "68"]);
        assert_eq!(h.ok(&["plateaus"]).trim(), "plateaus=1500,1006,576,68");
        assert_eq!(h.err(&["plateaus", "576", "1500", "68"]).0, Some(2));
        assert_eq!(h.err(&["plateaus", "1500", "576"]), (Some(1), "status=invalid".into()));

        assert_eq!(h.ok(&["aging"]).trim(), "aging=creation-policy");
        h.ok(&["aging", "900"]);
        assert_eq!(h.ok(&["aging"]).trim(), "aging=900");
        assert_eq!(h.err(&["aging", "299"]).1, "status=invalid");
        assert_eq!(h.ok(&["aging"]).trim(), "aging=900");

        let sock = h.socket.clone();
        drop(h);
        assert!(std::fs::symlink_metadata(&sock).is_err());
    }
}

#[test]
fn negative_protocol_and_stale_requests_change_nothing() {
    let mut h = Harness::new(false, Vec::new(), "negative");
    let (cap, before) = (h.side.host.administration(), h.side.host.paths().admin_revision());
    let mut s = connect(&h.socket);
    let (st, body) = h.raw(&mut s, &protocol::encode_request(&Request::QueryRoutes).unwrap(), 0).unwrap();
    assert_eq!(st, Status::Ok);
    let route = u64::from_str_radix(field(body.lines().next().unwrap(), "token"), 16).unwrap();
    let disable = Policy { discovery_disabled: true, estimate: None };
    for (req, expected) in [
        (framed(b""), Status::Malformed),
        (framed(b" v1 routes"), Status::Malformed),
        (framed(b"v1 "), Status::Malformed),
        (framed(b"v1  routes"), Status::Malformed),
        (framed(b"v99 routes"), Status::UnknownVersion),
        (framed(b"v1 bogus"), Status::UnknownOpcode),
        (framed(b"v1 set-route bad"), Status::Malformed),
        (protocol::encode_request(&Request::SetPlateaus(vec![576, 1500, 68])).unwrap(), Status::Invalid),
        (protocol::encode_request(&Request::SetRoutePolicy { route, expected: 5, policy: disable }).unwrap(), Status::Stale),
        (protocol::encode_request(&Request::SetRoutePolicy { route: route ^ 1, expected: 0, policy: disable }).unwrap(), Status::Stale),
    ] { assert_eq!(h.raw(&mut s, &req, 0).map(|r| r.0), Some(expected)); }
    assert_eq!(h.side.host.paths().admin_revision(), before);
    assert_eq!(h.side.host.admin_routes(&cap).unwrap().next().unwrap().policy, Default::default());

    let oversized = framed(&[b'x'; protocol::MAX_REQUEST_BODY + 1]);
    assert_eq!(h.raw(&mut s, &oversized[..LENGTH_PREFIX], 0).map(|r| r.0), Some(Status::Oversized));
    for _ in 0..4 { h.tick(0); }
    assert!(closed(&mut s) && h.side.host.paths().admin_revision() == before);
}

#[test]
fn peer_credentials_and_accept_refusals() {
    let me = unsafe { libc::geteuid() };
    let mut h = Harness::new(true, vec![me.wrapping_add(1)], "denied");
    let (cap, before) = (h.side.host.administration(), h.side.host.paths().admin_revision());
    let route = h.side.host.admin_routes(&cap).unwrap().next().unwrap();

    // SLOTS + 1 denied peers are refused Unauthorized at accept without occupying slots.
    let mut peers: Vec<UnixStream> = (0..=SLOTS).map(|_| connect(&h.socket)).collect();
    h.tick(0); h.tick(0);
    for peer in &mut peers {
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).unwrap();
        let len = u32::from_be_bytes(reply[..LENGTH_PREFIX].try_into().unwrap()) as usize;
        assert_eq!((reply.len(), protocol::decode_response(&reply[LENGTH_PREFIX..]).unwrap().status), (LENGTH_PREFIX + len, Status::Unauthorized));
    }
    assert_eq!(h.err(&["disable", "route", "0000000000000001"]).1, "status=unauthorized");
    assert_eq!((h.side.host.paths().admin_revision(), h.side.host.admin_routes(&cap).unwrap().next().unwrap()), (before, route));

    // Client::call still delivers accept-time refusals after the server closed.
    let mut client = Client::connect(&h.socket).unwrap();
    h.tick(0);
    assert_eq!(client.call(&Request::QueryRoutes).map(|r| r.status).ok(), Some(Status::Unauthorized));
    drop(h);

    let mut full = Harness::new(false, Vec::new(), "full");
    let _held: Vec<UnixStream> = (0..SLOTS).map(|_| connect(&full.socket)).collect();
    full.tick(0);
    let mut client = Client::connect(&full.socket).unwrap();
    full.tick(0);
    assert_eq!(client.call(&Request::QueryRoutes).map(|r| r.status).ok(), Some(Status::Busy));
}

#[test]
fn full_slots_and_deadlines_bound_trickling_blocked_and_idle_peers() {
    let mut h = Harness::new(false, Vec::new(), "slots");
    let mut held: Vec<UnixStream> = (0..SLOTS).map(|_| connect(&h.socket)).collect();
    h.tick(0);
    let mut extra = connect(&h.socket);
    h.tick(0);
    assert_eq!(read_reply(&mut extra).map(|r| r.0), Some(Status::Busy));
    assert!(closed(&mut extra));

    let query = protocol::encode_request(&Request::QueryRoutes).unwrap();
    held[0].write_all(&[0, 0]).unwrap();
    held[1].set_nonblocking(true).unwrap();
    held[3].write_all(&query).unwrap();
    for _ in 0..20_000 { let _ = held[1].write(&query); h.tick(SECOND); }
    assert_eq!(read_reply(&mut held[3]).map(|r| r.0), Some(Status::Ok));

    let frame_deadline = SECOND + FRAME_SECONDS * SECOND + 1;
    h.tick(frame_deadline);
    held[1].set_nonblocking(false).unwrap();
    held[1].set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(closed(&mut held[0]) && closed(&mut held[1]));

    let mut fresh = connect(&h.socket);
    assert_eq!(h.raw(&mut fresh, &query, frame_deadline).map(|r| r.0), Some(Status::Ok));

    h.tick(IDLE_SECONDS * SECOND + 1);
    assert!(closed(&mut held[2]));
    held[3].set_nonblocking(true).unwrap();
    assert!(matches!(held[3].read(&mut [0u8; 1]), Err(e) if e.kind() == ErrorKind::WouldBlock));

    h.tick(frame_deadline + IDLE_SECONDS * SECOND + 1);
    held[3].set_nonblocking(false).unwrap();
    assert!(closed(&mut held[3]) && closed(&mut fresh));
}

#[test]
fn socket_pathname_safety() {
    let mut side = side(false);
    let (cap, tb) = (side.host.administration(), side.endpoint.caller_timebase());
    let bind = |socket: PathBuf| Server::bind(&ControlConfig { socket, allow_uids: Vec::new() }, cap.clone(), tb);
    let (open, private, link_parent) = (private_dir("open"), private_dir("target"), private_dir("link-parent"));
    std::fs::set_permissions(&*open, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = link_parent.join("link");
    std::os::unix::fs::symlink(&*private, &link).unwrap();
    let file = private.join("control");
    std::fs::write(&file, b"keep").unwrap();
    for (path, kind) in [
        (PathBuf::from("relative/control"), ErrorKind::InvalidInput),
        (open.join("control"), ErrorKind::PermissionDenied),
        (link.join("control"), ErrorKind::PermissionDenied),
        (file.clone(), ErrorKind::AlreadyExists),
    ] { assert_eq!(bind(path).err().unwrap().kind(), kind); }
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");

    let socket = private.join("live");
    let live = bind(socket.clone()).unwrap();
    assert_eq!(bind(socket.clone()).err().unwrap().kind(), ErrorKind::AddrInUse);
    drop(live);
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    let replaced = bind(socket.clone()).unwrap();
    assert_eq!(std::fs::symlink_metadata(&socket).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::remove_file(&socket).unwrap();
    std::fs::write(&socket, b"other").unwrap();
    drop(replaced);
    assert_eq!(std::fs::read(&socket).unwrap(), b"other");

    // Zero units_per_second timebase must be rejected without creating a socket file.
    let zero_sock = private.join("zero-tb");
    let zero_tb = ntcp::CallerTimebase { units_per_second: 0, ..tb };
    assert_eq!(
        Server::bind(&ControlConfig { socket: zero_sock.clone(), allow_uids: Vec::new() }, cap, zero_tb).err().unwrap().kind(),
        ErrorKind::InvalidInput
    );
    assert!(std::fs::symlink_metadata(&zero_sock).is_err());

    // CLI parses arguments and plateau ordering locally before connecting to the socket.
    let missing = private.join("does-not-exist").to_string_lossy().into_owned();
    assert_eq!(ntcp_path_control::cli::main(&[missing.clone(), "bogus".into()]), 2);
    assert_eq!(ntcp_path_control::cli::main(&[missing, "plateaus".into(), "576".into(), "1500".into(), "68".into()]), 2);
}

#[test]
fn large_path_table_paginates_and_single_lookup_admin_avoids_lockout() {
    const COUNT: usize = 220;
    let local: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    let cfg = EndpointConfig {
        max_connections: COUNT + 4,
        max_listeners: 2,
        max_buffer_bytes: 128 * 1024 * 1024,
        connection: ConnectionConfig {
            mss: 1460,
            send_capacity: 4096,
            receive_capacity: 4096,
            timestamps: true,
            pmtud: Some(PmtudConfig::new(1500)),
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    };
    let (paths, limits) = ntcp_host::managed_limits(&cfg, 1, 1, 1, COUNT + 4, 1).unwrap();
    let mut host = Host::new(ContextId::new(88), paths, limits, cfg.connection.timebase, [2; 16]).unwrap();
    let ctx = host.register_link(
        InterfaceKey(1), 1500,
        ReceiveCapabilities {
            max_ip_packet: 65575,
            ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false },
            ipv6: Ipv6Receive::BaseHeader,
            gro: false,
        },
        Forwarding::Forwarder(ForwarderId(9)),
    ).unwrap();
    host.register_source(ScopedAddress::new(local.ip(), None).unwrap(), ctx.link()).unwrap();
    host.add_route(path::Route {
        destination: path::IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(),
        source: None, dscp: None, link: ctx.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0,
    }).unwrap();
    let mut endpoint = Endpoint::new(cfg.clone(), [8; 32], 0, move |req| match req {
        ntcp::AddressValidation::Bind { local: a } | ntcp::AddressValidation::Open { local: a, .. } => a == local.ip(),
        ntcp::AddressValidation::Incoming { destination, .. } => destination == local.ip(),
        ntcp::AddressValidation::Route { source, .. } => source == local.ip(),
    }).unwrap();
    host.attach(&mut endpoint).unwrap();
    endpoint.enable_output_reservations_with_capacity(1).unwrap();
    for i in 0..COUNT {
        let remote: SocketAddr = format!("198.51.{}.{}:8080", (i / 250) + 1, (i % 250) + 1).parse().unwrap();
        let src = SocketAddr::new(local.ip(), 2000 + i as u16);
        endpoint.connect_with_path_provider(0, src, remote, ManagedOpenOptions {
            transport: ActiveOpenOptions::from(&cfg.connection), dscp: 0,
            ipv4_options: OutgoingIpv4Options::default(), registration: None, receive_authority: None,
        }, &mut host).unwrap();
    }
    let dir = private_dir("large-paths");
    let socket = dir.join("control");
    let cap = host.administration();
    let server = Server::bind(&ControlConfig { socket: socket.clone(), allow_uids: Vec::new() }, cap, endpoint.caller_timebase()).unwrap();
    let mut h = Harness { _dir: dir, side: Side { host, endpoint }, server, socket };

    // Confirm raw single-page query returns a `next <cursor>` continuation (total > 64 KiB).
    let mut raw = connect(&h.socket);
    let (st, first_page) = h.raw(&mut raw, &protocol::encode_request(&Request::QueryPaths).unwrap(), 0).unwrap();
    assert_eq!(st, Status::Ok);
    assert!(first_page.lines().last().unwrap().starts_with("next "));

    // CLI paginates seamlessly and prints all 220 paths without `next` trailers or Capacity lockout.
    let all = h.ok(&["paths"]);
    let lines: Vec<&str> = all.lines().collect();
    assert_eq!(lines.len(), COUNT);
    assert!(lines.iter().all(|l| l.starts_with("path ")));

    // Single-object QueryPath lookup allows disable/estimate/enable on the last path without dumping the table.
    let target = field(lines[COUNT - 1], "token").to_string();
    assert!(h.ok(&["disable", "path", &target]).starts_with("applied generation=1"));
    assert!(h.ok(&["estimate", "path", &target, "1400"]).starts_with("applied generation=2"));
    assert!(h.ok(&["enable", "path", &target]).starts_with("applied generation=3"));
    let (st, single) = h.raw(&mut raw, &protocol::encode_request(&Request::QueryPath { path: u64::from_str_radix(&target, 16).unwrap() }).unwrap(), 0).unwrap();
    assert_eq!(st, Status::Ok);
    assert_eq!((field(&single, "generation"), field(&single, "disabled"), field(&single, "estimate")), ("3", "0", "1400"));
}
