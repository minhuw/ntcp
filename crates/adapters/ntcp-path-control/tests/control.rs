// Control server and ntcp-pathctl: real utility process round trips against
// a live Host, negative protocol and socket checks, credential allow-listing,
// and bounded slot / deadline enforcement.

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
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

const SECOND: u64 = 1_000_000;

struct Side {
    host: Host,
    endpoint: Endpoint,
}

fn config() -> EndpointConfig {
    EndpointConfig {
        max_connections: 2,
        max_listeners: 2,
        connection: ConnectionConfig {
            mss: 1460,
            send_capacity: 65536,
            receive_capacity: 65536,
            timestamps: true,
            pmtud: Some(PmtudConfig::new(1500)),
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    }
}

fn addresses(v6: bool) -> (SocketAddr, SocketAddr) {
    if v6 {
        (
            "[2001:db8::1]:1000".parse().unwrap(),
            "[2001:db8::2]:8080".parse().unwrap(),
        )
    } else {
        (
            "192.0.2.1:1000".parse().unwrap(),
            "192.0.2.2:8080".parse().unwrap(),
        )
    }
}

fn side(v6: bool) -> Side {
    let (local, remote) = addresses(v6);
    let cfg = config();
    let (paths, limits) = ntcp_host::managed_limits(&cfg, 1, 1, 1, 4, 1).unwrap();
    let mut host = Host::new(
        ContextId::new(77),
        paths,
        limits,
        cfg.connection.timebase,
        [1; 16],
    )
    .unwrap();
    let context = host
        .register_link(
            InterfaceKey(1),
            1500,
            ReceiveCapabilities {
                max_ip_packet: 65575,
                ipv4: Ipv4Receive::Enabled {
                    interpretation: false,
                    source_routes: false,
                },
                ipv6: Ipv6Receive::BaseHeader,
                gro: false,
            },
            Forwarding::Forwarder(ForwarderId(9)),
        )
        .unwrap();
    host.register_source(
        ScopedAddress::new(local.ip(), None).unwrap(),
        context.link(),
    )
    .unwrap();
    host.add_route(path::Route {
        destination: path::IpPrefix::new(if v6 { "::" } else { "0.0.0.0" }.parse().unwrap(), 0)
            .unwrap(),
        source: None,
        dscp: None,
        link: context.link(),
        next_hop: path::NextHop::Forwarder(ForwarderId(9)),
        metric: 0,
    })
    .unwrap();
    let mut endpoint = Endpoint::new(cfg.clone(), [7; 32], 0, move |request| match request {
        ntcp::AddressValidation::Bind { local: address }
        | ntcp::AddressValidation::Open { local: address, .. } => address == local.ip(),
        ntcp::AddressValidation::Incoming { destination, .. } => destination == local.ip(),
        ntcp::AddressValidation::Route { source, .. } => source == local.ip(),
    })
    .unwrap();
    host.attach(&mut endpoint).unwrap();
    endpoint
        .enable_output_reservations_with_capacity(1)
        .unwrap();
    endpoint
        .connect_with_path_provider(
            0,
            local,
            remote,
            ManagedOpenOptions {
                transport: ActiveOpenOptions::from(&cfg.connection),
                dscp: 0,
                ipv4_options: OutgoingIpv4Options::default(),
                registration: None,
                receive_authority: None,
            },
            &mut host,
        )
        .unwrap();
    Side { host, endpoint }
}

struct PrivateDir(PathBuf);

impl std::ops::Deref for PrivateDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("kept {}", self.0.display());
        } else {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
}

fn private_dir(name: &str) -> PrivateDir {
    let dir = std::env::temp_dir().join(format!("ntcp-pathctl-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    PrivateDir(dir)
}

fn serve(side: &mut Side, allow_uids: Vec<u32>, name: &str) -> (PrivateDir, Server, PathBuf) {
    let dir = private_dir(name);
    let socket = dir.join("control");
    let capability = side.host.administration();
    let server = Server::bind(
        &ControlConfig {
            socket: socket.clone(),
            allow_uids,
        },
        capability,
        side.endpoint.caller_timebase(),
    )
    .unwrap();
    (dir, server, socket)
}

fn pathctl(server: &mut Server, side: &mut Side, socket: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ntcp-pathctl"))
        .arg(socket)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(start.elapsed() < Duration::from_secs(20), "pathctl hung");
        server.service(&mut side.host, &mut side.endpoint, 0);
        std::thread::sleep(Duration::from_millis(1));
    }
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    assert!(
        output.status.success(),
        "pathctl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    line.trim()
        .split(' ')
        .find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
        .unwrap_or_else(|| panic!("{key} missing in {line}"))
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
        let mut side = side(v6);
        let (_dir, mut server, socket) =
            serve(&mut side, Vec::new(), if v6 { "rt6" } else { "rt4" });
        let mode = std::fs::symlink_metadata(&socket)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let routes = stdout(&pathctl(&mut server, &mut side, &socket, &["routes"]));
        let route = routes.lines().next().unwrap().to_string();
        let token = field(&route, "token").to_string();
        assert_eq!(field(&route, "generation"), "0");
        assert_eq!(field(&route, "disabled"), "0");
        let selected = stdout(&pathctl(
            &mut server,
            &mut side,
            &socket,
            &["select", if v6 { "::/0" } else { "0.0.0.0/0" }],
        ));
        assert_eq!(selected.trim(), format!("route token={token}"));

        let paths = stdout(&pathctl(&mut server, &mut side, &socket, &["paths"]));
        let path = paths.lines().next().unwrap().to_string();
        assert_eq!(field(&path, "route"), token);
        assert_eq!(field(&path, "next_hop"), "forwarder:9");
        assert_eq!(field(&path, "budget"), "1500");
        assert_eq!(field(&path, "accepted"), "1500:unlearned");
        assert_eq!(field(&path, "administrative_estimate"), "-");
        let path_token = field(&path, "token").to_string();
        let clients = stdout(&pathctl(
            &mut server,
            &mut side,
            &socket,
            &["clients", &path_token],
        ));
        assert!(
            clients.lines().any(|l| field(l, "kind") == "tcp"),
            "{clients}"
        );

        let applied = stdout(&pathctl(
            &mut server,
            &mut side,
            &socket,
            &["disable", "route", &token],
        ));
        assert_eq!(applied.trim(), "applied generation=1 affected_paths=1");
        let path = stdout(&pathctl(&mut server, &mut side, &socket, &["paths"]));
        assert_eq!(field(&path, "effective_disabled"), "route");
        assert_eq!(field(&path, "budget"), if v6 { "1280" } else { "576" });
        let cap = side.host.administration();
        let snapshot = side.host.admin_paths(&cap).unwrap().next().unwrap();
        assert!(snapshot.snapshot.discovery_disabled());

        let applied = stdout(&pathctl(
            &mut server,
            &mut side,
            &socket,
            &["estimate", "route", &token, "1400"],
        ));
        assert!(applied.starts_with("applied generation=2"), "{applied}");
        let path = stdout(&pathctl(&mut server, &mut side, &socket, &["paths"]));
        assert_eq!(field(&path, "administrative_estimate"), "1400:route");
        assert_eq!(field(&path, "accepted"), "1400:learned");
        assert_eq!(field(&path, "learned"), "1400");
        assert_eq!(field(&path, "retry_not_before"), "600000000");
        assert_eq!(field(&path, "budget"), if v6 { "1280" } else { "1400" });

        let denied = pathctl(
            &mut server,
            &mut side,
            &socket,
            &["set", "route", &token, "1"],
        );
        assert_eq!(denied.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&denied.stderr).trim(),
            "status=stale"
        );
        let route = stdout(&pathctl(&mut server, &mut side, &socket, &["routes"]));
        assert_eq!(field(&route, "generation"), "2");
        assert_eq!(field(&route, "disabled"), "1");
        assert_eq!(field(&route, "estimate"), "1400");

        let applied = stdout(&pathctl(
            &mut server,
            &mut side,
            &socket,
            &["set", "route", &token, "2"],
        ));
        assert!(applied.starts_with("applied generation=3"), "{applied}");
        let path = stdout(&pathctl(&mut server, &mut side, &socket, &["paths"]));
        assert_eq!(field(&path, "effective_disabled"), "-");
        assert_eq!(field(&path, "budget"), "1400");
        assert_eq!(field(&path, "administrative_estimate"), "-");

        let applied = stdout(&pathctl(
            &mut server,
            &mut side,
            &socket,
            &["disable", "path", &path_token],
        ));
        assert!(applied.starts_with("applied"), "{applied}");
        let path = stdout(&pathctl(&mut server, &mut side, &socket, &["paths"]));
        assert_eq!(field(&path, "effective_disabled"), "path");

        let plateaus = stdout(&pathctl(&mut server, &mut side, &socket, &["plateaus"]));
        assert_eq!(
            plateaus.trim(),
            "plateaus=65535,9001,8896,8500,1500,1492,1460,576,68"
        );
        stdout(&pathctl(
            &mut server,
            &mut side,
            &socket,
            &["plateaus", "1500", "1006", "576", "68"],
        ));
        let plateaus = stdout(&pathctl(&mut server, &mut side, &socket, &["plateaus"]));
        assert_eq!(plateaus.trim(), "plateaus=1500,1006,576,68");
        let invalid = pathctl(
            &mut server,
            &mut side,
            &socket,
            &["plateaus", "576", "1500", "68"],
        );
        assert_eq!(
            String::from_utf8_lossy(&invalid.stderr).trim(),
            "status=invalid"
        );
        let aging = stdout(&pathctl(&mut server, &mut side, &socket, &["aging"]));
        assert_eq!(aging.trim(), "aging=creation-policy");
        stdout(&pathctl(&mut server, &mut side, &socket, &["aging", "900"]));
        let aging = stdout(&pathctl(&mut server, &mut side, &socket, &["aging"]));
        assert_eq!(aging.trim(), "aging=900");
        let short = pathctl(&mut server, &mut side, &socket, &["aging", "299"]);
        assert_eq!(
            String::from_utf8_lossy(&short.stderr).trim(),
            "status=invalid"
        );
        let aging = stdout(&pathctl(&mut server, &mut side, &socket, &["aging"]));
        assert_eq!(aging.trim(), "aging=900");
        drop(server);
        assert!(std::fs::symlink_metadata(&socket).is_err());
    }
}

fn raw(
    stream: &mut UnixStream,
    server: &mut Server,
    side: &mut Side,
    frame: &[u8],
    now: u64,
) -> Option<(Status, String)> {
    stream.write_all(frame).unwrap();
    for _ in 0..4 {
        server.service(&mut side.host, &mut side.endpoint, now);
    }
    read_reply(stream)
}

fn read_reply(stream: &mut UnixStream) -> Option<(Status, String)> {
    let mut prefix = [0u8; LENGTH_PREFIX];
    stream.read_exact(&mut prefix).ok()?;
    let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
    stream.read_exact(&mut body).ok()?;
    let response = protocol::decode_response(&body).unwrap();
    Some((response.status, response.body))
}

fn connect(socket: &Path) -> UnixStream {
    let stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn closed(stream: &mut UnixStream) -> bool {
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => return true,
            Ok(_) => continue,
            Err(e) => return e.kind() == std::io::ErrorKind::ConnectionReset,
        }
    }
}

fn framed(body: &[u8]) -> Vec<u8> {
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    frame
}

#[test]
fn malformed_unknown_oversized_and_stale_requests_change_nothing() {
    let mut side = side(false);
    let (_dir, mut server, socket) = serve(&mut side, Vec::new(), "negative");
    let cap = side.host.administration();
    let before = side.host.paths().admin_revision();
    let mut s = connect(&socket);
    let (status, body) = raw(
        &mut s,
        &mut server,
        &mut side,
        &protocol::encode_request(&Request::QueryRoutes),
        0,
    )
    .unwrap();
    assert_eq!(status, Status::Ok);
    let route = u64::from_str_radix(field(body.lines().next().unwrap(), "token"), 16).unwrap();
    let disable = Policy {
        discovery_disabled: true,
        estimate: None,
    };

    assert_eq!(
        raw(&mut s, &mut server, &mut side, &framed(b"v99 routes"), 0).map(|r| r.0),
        Some(Status::UnknownVersion)
    );
    assert_eq!(
        raw(&mut s, &mut server, &mut side, &framed(b"v1 bogus"), 0).map(|r| r.0),
        Some(Status::UnknownOpcode)
    );
    assert_eq!(
        raw(&mut s, &mut server, &mut side, &framed(b"v1 set-route bad"), 0).map(|r| r.0),
        Some(Status::Malformed)
    );
    assert_eq!(
        raw(
            &mut s,
            &mut server,
            &mut side,
            &protocol::encode_request(&Request::SetRoutePolicy {
                route,
                expected: 5,
                policy: disable,
            }),
            0,
        )
        .map(|r| r.0),
        Some(Status::Stale)
    );
    assert_eq!(
        raw(
            &mut s,
            &mut server,
            &mut side,
            &protocol::encode_request(&Request::SetRoutePolicy {
                route: route ^ 1,
                expected: 0,
                policy: disable,
            }),
            0,
        )
        .map(|r| r.0),
        Some(Status::Stale)
    );
    assert_eq!(side.host.paths().admin_revision(), before);
    assert_eq!(
        side.host.admin_routes(&cap).unwrap().next().unwrap().policy,
        Default::default()
    );

    let oversized = framed(&[b'x'; protocol::MAX_REQUEST_BODY + 1]);
    assert_eq!(
        raw(
            &mut s,
            &mut server,
            &mut side,
            &oversized[..LENGTH_PREFIX],
            0,
        )
        .map(|r| r.0),
        Some(Status::Oversized)
    );
    for _ in 0..4 {
        server.service(&mut side.host, &mut side.endpoint, 0);
    }
    assert!(closed(&mut s));
    assert_eq!(side.host.paths().admin_revision(), before);
}

#[test]
fn peer_credentials_outside_the_allow_list_are_refused_without_taking_slots() {
    let mut side = side(true);
    let me = unsafe { libc::geteuid() };
    let (_dir, mut server, socket) = serve(&mut side, vec![me.wrapping_add(1)], "denied");
    let cap = side.host.administration();
    let before = side.host.paths().admin_revision();
    let route = side.host.admin_routes(&cap).unwrap().next().unwrap();

    // SLOTS + 1 denied peers are each answered Unauthorized at accept and closed.
    let mut peers: Vec<UnixStream> = (0..=SLOTS).map(|_| connect(&socket)).collect();
    server.service(&mut side.host, &mut side.endpoint, 0);
    server.service(&mut side.host, &mut side.endpoint, 0);
    for peer in &mut peers {
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).unwrap();
        let len = u32::from_be_bytes(reply[..LENGTH_PREFIX].try_into().unwrap()) as usize;
        assert_eq!(reply.len(), LENGTH_PREFIX + len);
        assert_eq!(
            protocol::decode_response(&reply[LENGTH_PREFIX..])
                .unwrap()
                .status,
            Status::Unauthorized
        );
    }

    let denied = pathctl(
        &mut server,
        &mut side,
        &socket,
        &["disable", "route", "0000000000000001"],
    );
    assert_eq!(
        String::from_utf8_lossy(&denied.stderr).trim(),
        "status=unauthorized"
    );
    assert_eq!(side.host.paths().admin_revision(), before);
    assert_eq!(side.host.admin_routes(&cap).unwrap().next().unwrap(), route);
}

#[test]
fn full_slots_answer_busy_and_deadlines_bound_trickling_blocked_and_idle_peers() {
    let mut side = side(false);
    let (_dir, mut server, socket) = serve(&mut side, Vec::new(), "slots");
    let mut held: Vec<UnixStream> = (0..SLOTS).map(|_| connect(&socket)).collect();
    server.service(&mut side.host, &mut side.endpoint, 0);
    let mut extra = connect(&socket);
    server.service(&mut side.host, &mut side.endpoint, 0);
    assert_eq!(read_reply(&mut extra).map(|r| r.0), Some(Status::Busy));
    assert!(closed(&mut extra));

    held[0].write_all(&[0, 0]).unwrap();
    let query = protocol::encode_request(&Request::QueryRoutes);
    held[1].set_nonblocking(true).unwrap();
    held[3].write_all(&query).unwrap();
    for _ in 0..20_000 {
        let _ = held[1].write(&query);
        server.service(&mut side.host, &mut side.endpoint, SECOND);
    }
    assert_eq!(read_reply(&mut held[3]).map(|r| r.0), Some(Status::Ok));

    let frame_deadline = SECOND + FRAME_SECONDS * SECOND + 1;
    server.service(&mut side.host, &mut side.endpoint, frame_deadline);
    assert!(closed(&mut held[0]));
    held[1].set_nonblocking(false).unwrap();
    held[1]
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert!(closed(&mut held[1]));

    let mut fresh = connect(&socket);
    assert_eq!(
        raw(&mut fresh, &mut server, &mut side, &query, frame_deadline).map(|r| r.0),
        Some(Status::Ok)
    );

    server.service(
        &mut side.host,
        &mut side.endpoint,
        IDLE_SECONDS * SECOND + 1,
    );
    assert!(closed(&mut held[2]));
    held[3].set_nonblocking(true).unwrap();
    let mut byte = [0u8; 1];
    assert!(
        matches!(held[3].read(&mut byte), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    );
    server.service(
        &mut side.host,
        &mut side.endpoint,
        frame_deadline + IDLE_SECONDS * SECOND + 1,
    );
    held[3].set_nonblocking(false).unwrap();
    assert!(closed(&mut held[3]));
    assert!(closed(&mut fresh));
}

#[test]
fn socket_pathname_safety() {
    let mut side = side(false);
    let (cap, timebase) = (side.host.administration(), side.endpoint.caller_timebase());
    let bind = |socket: PathBuf| {
        Server::bind(
            &ControlConfig {
                socket,
                allow_uids: Vec::new(),
            },
            cap.clone(),
            timebase,
        )
    };
    assert!(bind(PathBuf::from("relative/control")).is_err());
    let open = private_dir("open");
    std::fs::set_permissions(&*open, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        bind(open.join("control")).err().unwrap().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let private = private_dir("target");
    let link_parent = private_dir("link-parent");
    let link = link_parent.join("link");
    std::os::unix::fs::symlink(&*private, &link).unwrap();
    assert_eq!(
        bind(link.join("control")).err().unwrap().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let file = private.join("control");
    std::fs::write(&file, b"keep").unwrap();
    assert_eq!(
        bind(file.clone()).err().unwrap().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    let socket = private.join("live");
    let live = bind(socket.clone()).unwrap();
    assert_eq!(
        bind(socket.clone()).err().unwrap().kind(),
        std::io::ErrorKind::AddrInUse
    );
    drop(live);
    let stale = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    drop(stale);
    assert!(std::fs::symlink_metadata(&socket).is_ok());
    let replaced = bind(socket.clone()).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&socket)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    std::fs::remove_file(&socket).unwrap();
    std::fs::write(&socket, b"other").unwrap();
    drop(replaced);
    assert_eq!(std::fs::read(&socket).unwrap(), b"other");
}

#[test]
fn refusals_at_accept_reach_client_call_after_the_server_closed() {
    let mut side = side(false);
    let me = unsafe { libc::geteuid() };
    let (_dir, mut server, socket) = serve(&mut side, vec![me.wrapping_add(1)], "refused");
    let mut client = Client::connect(&socket).unwrap();
    server.service(&mut side.host, &mut side.endpoint, 0);
    assert_eq!(
        client.call(&Request::QueryRoutes).map(|r| r.status).ok(),
        Some(Status::Unauthorized)
    );
    drop(server);

    let (_dir, mut server, socket) = serve(&mut side, Vec::new(), "full");
    let held: Vec<UnixStream> = (0..SLOTS).map(|_| connect(&socket)).collect();
    server.service(&mut side.host, &mut side.endpoint, 0);
    let mut client = Client::connect(&socket).unwrap();
    server.service(&mut side.host, &mut side.endpoint, 0);
    assert_eq!(
        client.call(&Request::QueryRoutes).map(|r| r.status).ok(),
        Some(Status::Busy)
    );
    drop(held);
}
