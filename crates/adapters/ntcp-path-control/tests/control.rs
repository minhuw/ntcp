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
        let start = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(20), "pathctl hung");
            self.tick(0);
            std::thread::sleep(Duration::from_millis(1));
        }
        child.wait_with_output().unwrap()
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
//# - Change the PMTU value associated with a given route.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//# It is suggested that an implementation provides a way for a system utility program to:
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//# - Specify that Path MTU Discovery not be done on a given path.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//# - Change the PMTU value associated with a given path.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
//# We suggest that an implementation provide a way for a system utility program to:
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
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
        assert_eq!(h.err(&["plateaus", "576", "1500", "68"]).1, "status=invalid");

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
    let (st, body) = h.raw(&mut s, &protocol::encode_request(&Request::QueryRoutes), 0).unwrap();
    assert_eq!(st, Status::Ok);
    let route = u64::from_str_radix(field(body.lines().next().unwrap(), "token"), 16).unwrap();
    let disable = Policy { discovery_disabled: true, estimate: None };
    for (req, expected) in [
        (framed(b"v99 routes"), Status::UnknownVersion),
        (framed(b"v1 bogus"), Status::UnknownOpcode),
        (framed(b"v1 set-route bad"), Status::Malformed),
        (protocol::encode_request(&Request::SetRoutePolicy { route, expected: 5, policy: disable }), Status::Stale),
        (protocol::encode_request(&Request::SetRoutePolicy { route: route ^ 1, expected: 0, policy: disable }), Status::Stale),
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

    let query = protocol::encode_request(&Request::QueryRoutes);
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
}
