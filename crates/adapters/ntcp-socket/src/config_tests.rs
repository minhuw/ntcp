// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::run_child;
use crate::{ChildTest, TestDir};

const BASE: &str = "io.interface=ntcp0\nio.address=10.73.0.2\n";
const UNMANAGED: &str = "socket.fast_open_managed_keys=false\n";
const HOUR: u64 = 3_600_000_000;

fn ok(s: &str) -> SocketConfig { SocketConfig::parse(&format!("{BASE}{s}")).unwrap() }
fn reject(base: &str, cases: &[&str]) {
    for c in cases { assert!(SocketConfig::parse(&format!("{base}{c}\n")).is_err(), "{c}"); }
}
fn reject_vals(base: &str, key: &str, vals: &[&str]) {
    for v in vals { assert!(SocketConfig::parse(&format!("{base}{key}={v}\n")).is_err(), "{key}={v}"); }
}
fn this_boot() -> (ntcp_clock::BootId, u64) {
    let mut clock = ntcp_clock::TransportClock::new().unwrap();
    let now = clock.sample().unwrap().ticks;
    (clock.characterization().boot_id, now)
}
fn other_boot(boot: ntcp_clock::BootId) -> String {
    let t = boot.to_string();
    format!("{}{}", if t.starts_with('0') { '1' } else { '0' }, &t[1..])
}
fn lease_lines(boot: impl std::fmt::Display, nb: u64, issue: u64, accept: u64) -> String {
    format!("socket.fast_open_key_boot_id={boot}\nsocket.fast_open_key_not_before_us={nb}\nsocket.fast_open_key_issue_until_us={issue}\nsocket.fast_open_key_accept_until_us={accept}\n")
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Actual IPv4/IPv6 endpoints repeatedly reuse credentials before expiry, reject expired SYN data at admission and complete ordinary TCP byte delivery with fresh-cookie learning or no-cookie fallback. HMAC keeps current/previous epochs; LinuxSipHash24 keeps raw bytes under finite key leases. Raw epoch-independent codec vectors are not server acceptance evidence. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The rest of the connection proceeds like a normal TCP connection. The
//# client can repeat many Fast Open operations once it acquires a cookie
//# (until the cookie is expired by the server).
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for
//# cookie expiration is detailed in the "Security Considerations" section
//# (Section 5). This can be done by either periodically changing the server
//# key used to generate cookies or including a timestamp when generating
//# the cookie.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid,
//# i.e., it has not expired and the cookie authenticates the client IP
//# address.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Repeated Fast Open, manual key revocation, finite HMAC epochs and LinuxSipHash24 key leases are exercised through actual endpoints in both IP families. Admission checks issue/accept deadlines without timer service; expired and invalid credentials complete ordinary TCP, fresh keys teach usable replacements, and same-key reinstalls cannot renew expired leases in the endpoint authority across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux epoch-independent codec tests are not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# Once the client obtains the cookie from the target server, it can
//# perform subsequent TFO connections until the cookie is expired by the
//# server.
#[test]
fn a_lease_is_refused_unless_it_names_this_boot_and_is_unexpired() {
    let (boot, now) = this_boot();
    let (issue, accept) = (now + HOUR, now + 2 * HOUR);
    let parse = |lease: String| SocketConfig::parse(&format!("{BASE}{UNMANAGED}{lease}"));
    parse(lease_lines(boot, now, issue, accept)).unwrap();
    parse(lease_lines(boot, now - 2, now - 1, accept)).unwrap();
    let unnamed = lease_lines(boot, now, issue, accept).split_once('\n').unwrap().1.to_string();
    for bad in [
        unnamed, format!("socket.fast_open_key_boot_id={boot}\n"),
        lease_lines(other_boot(boot), now, issue, accept), lease_lines("x", now, issue, accept),
        lease_lines("1", now, issue, accept), lease_lines(boot.to_string().to_uppercase().replace('-', "_"), now, issue, accept),
        lease_lines(boot, now - 2, now - 1, now), lease_lines(boot, now + HOUR, issue + 1, accept),
        lease_lines(boot, 10, 110, 210),
    ] { assert!(parse(bad).is_err()); }
    let cfg = parse(lease_lines(boot, now, issue, accept)).unwrap();
    cfg.check_fast_open_leases(boot, accept - 1).unwrap();
    assert!(cfg.check_fast_open_leases(boot, accept).is_err());
    assert!(cfg.check_fast_open_leases(ntcp_clock::BootId::parse(&other_boot(boot)).unwrap(), now).is_err());
}

#[test]
fn fast_open_cookie_lifetime_and_key_leases() {
    let (boot, now) = this_boot();
    let (nb, issue, accept) = (now, now + HOUR, now + 2 * HOUR);
    let lease = lease_lines(boot, nb, issue, accept);
    let cfg = ok(&format!("{UNMANAGED}socket.fast_open_cookie_lifetime_us=100\n{lease}"));
    assert_eq!((cfg.fast_open_managed_keys, cfg.fast_open_cookie_lifetime.as_micros(), cfg.fast_open_key_boot_id), (Some(false), 100, Some(boot)));
    assert_eq!(cfg.fast_open_key_lease.unwrap(), ntcp::FastOpenKeyLease { not_before: nb, issue_until: issue, accept_until: accept, units_per_second: 1_000_000 });
    let id = format!("socket.fast_open_key_boot_id={boot}");
    for s in [
        "socket.fast_open_cookie_lifetime_us=0".into(), "socket.fast_open_cookie_lifetime_us=18446744073709551615".into(),
        "socket.fast_open_managed_keys=1".into(), format!("{id}\nsocket.fast_open_key_issue_until_us={issue}"),
        format!("{id}\nsocket.fast_open_key_issue_until_us={issue}\nsocket.fast_open_key_accept_until_us={}", issue - 1),
        format!("socket.fast_open_managed_keys=true\n{lease}"),
        format!("{id}\nsocket.fast_open_key_issue_until_us={issue}\nsocket.fast_open_key_accept_until_us={accept}"),
    ] { assert!(SocketConfig::parse(&format!("{BASE}{s}")).is_err(), "{s}"); }

    #[cfg(feature = "tfo-linux-cookie")]
    {
        const RAW: &str = "socket.fast_open_cookie=linux-siphash24\nsocket.fast_open_key=00112233445566778899aabbccddeeff\n";
        let primary = lease_lines(boot, now, now + HOUR, now + HOUR);
        for s in ["", UNMANAGED] { assert!(SocketConfig::parse(&format!("{BASE}{RAW}{s}")).is_err()); ok(&format!("{RAW}{s}{primary}")); }
        (ok(&format!("{RAW}socket.fast_open_managed_keys=true\n")), ok(UNMANAGED), ok(""));
        let key = |n: &str, h: &str, (f, i, a): (u64, u64, u64)| format!(
            "socket.fast_open_key.{n}={h}\nsocket.fast_open_key.{n}.not_before_us={f}\nsocket.fast_open_key.{n}.issue_until_us={i}\nsocket.fast_open_key.{n}.accept_until_us={a}\n"
        );
        let (a, b) = ("0102030405060708090a0b0c0d0e0f10", "1112131415161718191a1b1c1d1e1f20");
        let (live, next) = ((now, now + HOUR, now + HOUR), (now + HOUR, now + 2 * HOUR, now + 2 * HOUR));
        let cfg = ok(&format!("{RAW}{primary}{}{}", key("next", a, live), key("later", b, next)));
        assert_eq!((cfg.fast_open_keys.len(), &cfg.fast_open_keys[0].key, cfg.fast_open_keys[1].lease.not_before),
            (2, &ntcp::LinuxSipHash24Key::new(core::array::from_fn(|i| i as u8 + 1)), now + HOUR));
        let id = format!("socket.fast_open_key_boot_id={boot}\n");
        ok(&format!("{id}{}", key("next", a, live)));
        for s in [
            key("next", a, live), format!("{id}{}", key("next", a, (now - 2, now - 1, now))),
            format!("{id}{}", key("next", a, (now, now + HOUR, now))), format!("{id}{}", key("next", "short", live)),
            format!("{id}socket.fast_open_key.next.issue_until_us={}\n", now + 1), format!("{id}socket.fast_open_key.next={a}\n"),
            format!("{id}{}socket.fast_open_key.next.other=1\n", key("next", a, live)),
            format!("{id}{}{}", key("x", a, live), key("y", a, next)),
            format!("{RAW}{primary}{}", key("next", "00112233445566778899aabbccddeeff", live)),
        ] { assert!(SocketConfig::parse(&format!("{BASE}{s}")).is_err(), "{s}"); }
    }
    #[cfg(not(feature = "tfo-linux-cookie"))]
    assert!(SocketConfig::parse(&format!("{BASE}socket.fast_open_key.next=0102030405060708090a0b0c0d0e0f10\n")).is_err());
}

#[test]
fn parser_defaults_layering_and_typed_validation() {
    let default = SocketConfig::new("ntcp0", "10.73.0.2".parse::<IpAddr>().unwrap());
    let base = ok("");
    assert_eq!(format!("{base:?}"), format!("{default:?}"));
    assert_eq!(SocketConfig::parse(&format!(" # comment\n\n {BASE}io.prefix = 24\n")).unwrap().io.prefix, Some(24));
    assert_eq!((base.tcp.max_connections, base.tcp.max_listeners, base.tcp.max_control_packets, base.tcp.max_buffer_bytes), (512, 512, 512, 128 * 1024 * 1024));
    assert_eq!((base.tcp.connection.send_capacity, base.tcp.connection.receive_capacity, base.tcp.connection.mss, base.tcp.connection.send_ip_payload_limit), (65536, 65536, 1460, 1480));
    assert!(base.tcp.connection.receive_ip_payload_limit == ntcp::ConnectionConfig::default().receive_ip_payload_limit && base.validate().is_ok() && base.tcp.connection.pacing.is_none());

    let paced = ok("io.backend=af-packet\nio.next_hop_mac=02:00:00:00:00:01\ntcp.pacing=true\ntcp.pacing_gain_percent=150\ntcp.pacing_max_bytes_per_second=18446744073709551615\ntcp.pacing_burst_segments=3");
    assert_eq!(paced.tcp.connection.pacing.unwrap(), ntcp::PacingConfig { rate_gain_percent: 150, max_bytes_per_second: Some(u64::MAX), max_burst_segments: 3, initial_window_burst: true });
    for (s, exp) in [("", true), ("\ntcp.pacing_initial_window_burst=false", false), ("\ntcp.pacing_initial_window_burst=true", true)] {
        assert_eq!(ok(&format!("tcp.pacing=true{s}")).tcp.connection.pacing.unwrap().initial_window_burst, exp);
    }
    for tuning in ["tcp.pacing_gain_percent=150", "tcp.pacing_burst_segments=3", "tcp.pacing_max_bytes_per_second=4000"] {
        for enabled in ["true", "false"] {
            for s in [format!("{tuning}\ntcp.pacing={enabled}"), format!("tcp.pacing={enabled}\n{tuning}")] {
                assert_eq!(SocketConfig::parse(&format!("{BASE}{s}")).is_ok(), enabled == "true");
            }
        }
    }
    for s in [
        "unknown=x", "io.interface=other", "io.address=10.0.0.1", "io.prefix=33", "io.prefix=-1", "io.prefix=+1",
        "tcp.pacing=1", "tcp.pacing_initial_window_burst=false", "tcp.pacing=true\ntcp.pacing_initial_window_burst=1",
        "tcp.pacing=true # inline", "[section]", "io.backend=native", "io.next_hop_mac=02:00:00:00:00:01",
        "tcp.pacing_gain_percent=125", "tcp.pacing_burst_segments=2", "tcp.pacing_max_bytes_per_second=1",
        "tcp.pacing=true\ntcp.pacing_gain_percent=0", "tcp.pacing=true\ntcp.pacing_gain_percent=65536",
        "tcp.pacing=true\ntcp.pacing_max_bytes_per_second=0", "tcp.pacing=true\ntcp.pacing_max_bytes_per_second=18446744073709551616",
        "tcp.pacing=true\ntcp.pacing_burst_segments=0", "tcp.pacing=true\ntcp.pacing_burst_segments=4294967295",
        "io.backend=af-packet\nio.next_hop_mac=00:00:00:00:00:00", "io.backend=af-packet\nio.next_hop_mac=01:00:00:00:00:01",
        "io.backend=af-packet\nio.next_hop_mac=2:00:00:00:00:01", "io.backend=af-packet\nio.next_hop_mac=02:00:00:00:00:gg",
    ] { assert_eq!(SocketConfig::parse(&format!("{BASE}{s}")).unwrap_err().kind(), io::ErrorKind::InvalidInput, "{s}"); }
    reject(BASE, &["backend=1", "interface=1", "address=1", "prefix=1", "next_hop_mac=1", "pacing=1", "pacing_gain_percent=1", "pacing_burst_segments=1", "pacing_max_bytes_per_second=1"]);
    reject("", &["io.interface=ntcp0", "io.address=10.73.0.2", "io.interface=\"ntcp0\"\nio.address=10.73.0.2", "io.interface=ntcp0\nio.address=::1", "io.interface=ntcp0\nio.address=127.0.0.1", "io.interface=ntcp0\nio.address=224.0.0.1"]);

    let mut typed = default;
    typed.tcp.connection.pacing = Some(ntcp::PacingConfig::default());
    assert!(typed.validate().is_ok());
    let invalid: &[fn(&mut SocketConfig)] = &[
        |c| c.tcp.connection.pacing = Some(ntcp::PacingConfig { max_burst_segments: u32::MAX, ..Default::default() }),
        |c| c.tcp.connection.timebase.units_per_second = 1_000_000_000, |c| c.tcp.connection.send_ip_payload_limit = 65516,
        |c| c.tcp.ipv4_options_enabled = true, |c| c.tcp.max_connections = 0, |c| c.tcp.max_listeners = 0,
        |c| c.tcp.preallocate_connections = 513, |c| { c.tcp.preallocate_connections = 1; c.tcp.max_buffer_bytes = 1; },
        |c| c.tcp.connection.send_capacity = 0, |c| c.tcp.connection.rto_min_us = 0, |c| c.tcp.connection.tlp = true,
        |c| c.tcp.dscp = 64, |c| c.tcp.connection.keepalive = Some(ntcp::KeepaliveConfig { idle_us: 1, ..Default::default() }),
        |c| c.tcp.connection.keepalive = Some(ntcp::KeepaliveConfig { send_garbage: true, ..Default::default() }),
    ];
    for mutate in invalid { let mut c = base.clone(); mutate(&mut c); assert!(c.validate().is_err(), "{c:?}"); }
    let mut eth = base.clone();
    (eth.io.backend, eth.io.next_hop_mac) = (Backend::AfPacket, Some([2, 0, 0, 0, 0, 1]));
    assert!(eth.validate().is_ok() && format!("{:?}", eth.tcp) == format!("{:?}", base.tcp));
}

#[test]
fn bounded_regular_utf8_file() {
    let dir = TestDir::new(&format!("ntcp-config-{}", std::process::id()));
    let path = dir.join("config");
    std::fs::write(&path, BASE).unwrap();
    assert_eq!(format!("{:?}", SocketConfig::from_file(&path).unwrap()), format!("{:?}", ok("")));
    std::fs::write(&path, [0xff]).unwrap();
    assert_eq!(SocketConfig::from_file(&path).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    let mut exact = format!("{BASE}#");
    exact.push_str(&"x".repeat(MAX_FILE_BYTES - exact.len()));
    std::fs::write(&path, &exact).unwrap();
    assert!(SocketConfig::from_file(&path).is_ok());
    exact.push('x');
    std::fs::write(&path, &exact).unwrap();
    assert!(SocketConfig::from_file(&path).is_err() && SocketConfig::parse(&exact).is_err());
    std::fs::remove_file(&path).unwrap();
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(SocketConfig::from_file(&path).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    std::fs::remove_file(&path).unwrap();
    assert!(SocketConfig::from_file(std::env::temp_dir()).is_err());
    assert_eq!(SocketConfig::from_file(&path).unwrap_err().kind(), io::ErrorKind::NotFound);
}

#[test]
fn selection_subprocess() {
    const CHILD: &str = "NTCP_CONFIG_TEST_CHILD";
    let Ok(scenario) = std::env::var(CHILD) else {
        let dir = TestDir::new(&format!("ntcp-selection-{}", std::process::id()));
        for s in ["native", "typed", "invalid", "missing", "malformed", "file", "race", "configure-race", "fork", "reentrant"] {
            let path = dir.join("config");
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "config::tests::selection_subprocess", "--nocapture"]).env(CHILD, s).env_remove("NTCP_SOCKET_CONFIG");
            if matches!(s, "missing" | "malformed" | "file") {
                if s != "missing" { std::fs::write(&path, if s == "file" { BASE } else { "invalid" }).unwrap(); }
                cmd.env("NTCP_SOCKET_CONFIG", &path);
            }
            for k in ["BACKEND", "TUN", "IFACE", "ADDR", "PREFIX", "NEXT_HOP_MAC", "PACING"] { cmd.env(format!("NTCP_SOCKET_{k}"), "invalid"); }
            assert!(cmd.child_passed(), "{s}");
            if matches!(s, "malformed" | "file") { std::fs::remove_file(&path).unwrap(); }
        }
        return;
    };
    let config = ok("");
    let classify = || crate::ntcp_boundary_socket(libc::AF_INET, libc::SOCK_STREAM);
    let already = |c| assert_eq!(crate::configure(c).unwrap_err().raw_os_error(), Some(libc::EALREADY));
    match scenario.as_str() {
        "native" => {
            assert_eq!(classify(), 0);
            let fd = unsafe { crate::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert!(fd >= 0 && crate::ntcp_boundary_fd(fd) == 0);
            unsafe { libc::syscall(libc::SYS_close, fd); }
            already(config);
        }
        "file" => {
            assert_eq!(classify(), 1);
            assert_eq!(format!("{:?}", crate::CONFIG.get().unwrap().as_ref().unwrap().as_ref().unwrap()), format!("{config:?}"));
            already(config);
        }
        "typed" => { crate::configure(config.clone()).unwrap(); assert_eq!(classify(), 1); already(config); }
        "configure-race" => {
            let b = std::sync::Arc::new(std::sync::Barrier::new(8));
            let ts: Vec<_> = (0..8).map(|_| { let (b, c) = (b.clone(), config.clone()); std::thread::spawn(move || { b.wait(); crate::configure(c) }) }).collect();
            let mut wins = 0;
            for t in ts { match t.join().unwrap() { Ok(()) => wins += 1, Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EALREADY)) } }
            assert_eq!((wins, classify()), (1, 1));
        }
        "fork" => {
            crate::PID.store(std::process::id() as i32, std::sync::atomic::Ordering::Release);
            let ((rtx, rrx), (dtx, drx)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
            let t = std::thread::spawn(move || { crate::CONFIG.get_or_init(|| { rtx.send(()).unwrap(); drx.recv().unwrap(); Ok(Some(config)) }); });
            rrx.recv().unwrap();
            let pid = unsafe { libc::syscall(libc::SYS_fork) };
            assert!(pid >= 0);
            if pid == 0 {
                let ok = classify() == -1 && crate::errno() == libc::EOWNERDEAD;
                unsafe { libc::syscall(libc::SYS_exit_group, if ok { 0 } else { 1 }); }
                unreachable!();
            }
            let mut status = 0;
            assert_eq!((unsafe { libc::waitpid(pid as i32, &mut status, 0) }, status), (pid as i32, 0));
            dtx.send(()).unwrap();
            t.join().unwrap();
        }
        "reentrant" => {
            crate::DEPTH.with(|d| d.set(1));
            assert_eq!((classify(), crate::errno()), (-1, libc::EDEADLK));
            crate::DEPTH.with(|d| d.set(0));
            let old = crate::set_internal(true);
            assert_eq!(crate::configure(config.clone()).unwrap_err().raw_os_error(), Some(libc::EDEADLK));
            crate::set_internal(old);
            assert!(crate::CONFIG.get().is_none());
            crate::configure(config).unwrap();
        }
        "invalid" => {
            let mut bad = config.clone();
            bad.tcp.connection.pacing = Some(ntcp::PacingConfig { rate_gain_percent: 0, ..Default::default() });
            assert_eq!(crate::configure(bad).unwrap_err().kind(), io::ErrorKind::InvalidInput);
            assert_eq!((classify(), unsafe { crate::socket(libc::AF_INET, libc::SOCK_STREAM, 0) }, crate::errno()), (-1, -1, libc::EINVAL));
            already(config);
        }
        "missing" | "malformed" => {
            let exp = if scenario == "missing" { libc::ENOENT } else { libc::EINVAL };
            for _ in 0..2 { assert_eq!((unsafe { crate::socket(libc::AF_INET, libc::SOCK_STREAM, 0) }, crate::errno()), (-1, exp)); }
            already(config);
        }
        "race" => {
            let b = std::sync::Arc::new(std::sync::Barrier::new(2));
            let t = std::thread::spawn({ let b = b.clone(); move || { b.wait(); crate::configure(config) } });
            b.wait();
            let (managed, cfg) = (classify(), t.join().unwrap());
            match managed { 0 => assert_eq!(cfg.unwrap_err().raw_os_error(), Some(libc::EALREADY)), 1 => cfg.unwrap(), _ => panic!("selection failed") }
            assert_eq!(classify(), managed);
        }
        _ => unreachable!(),
    }
}

#[cfg(feature = "packet-test")]
#[test]
fn packet_profile_ignores_production_configuration() {
    if !crate::test_support::run_child_env("config::tests::packet_profile_ignores_production_configuration", "NTCP_CONFIG_PACKET_CHILD", &[("NTCP_SOCKET_CONFIG", "/nonexistent/ntcp-config")]) { return; }
    crate::packet_test::start(("192.0.2.1".parse::<IpAddr>().unwrap(), crate::packet_profile::Profile::Baseline)).unwrap();
    let fd = unsafe { crate::packet_test::packet_socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    assert!(fd >= 0 && crate::ntcp_boundary_fd(fd) == 1 && crate::CONFIG.get().is_none() && unsafe { crate::close(fd) } == 0);
    crate::packet_test::stop();
}

#[test]
fn destination_route_api_before_config_does_not_select_runtime() {
    if !run_child("config::tests::destination_route_api_before_config_does_not_select_runtime", "NTCP_ROUTE_NO_CONFIG_CHILD") { return; }
    assert_eq!(crate::set_destination_route("192.0.2.1".parse::<IpAddr>().unwrap(), None).unwrap_err().raw_os_error(), Some(libc::EINVAL));
    assert!(crate::CONFIG.get().is_none() && crate::RUNTIME.get().is_none());
}

#[test]
fn io_and_socket_options_validation() {
    let base = ok("");
    assert_eq!((base.io.output_reservation_timeout_ms, base.io.egress_capacity, base.io.gso), (1000, 32, None));
    assert_eq!((base.socket.notsent_lowat, base.socket.fast_open_client_enabled, base.io.receive_aggregation, base.socket.fast_open_client_policy),
        (u32::MAX, true, false, ntcp::FastOpenClientPolicy::RequireCookie));
    for v in ["1", "1000", "4294967295"] { assert_eq!(ok(&format!("io.output_reservation_timeout_ms={v}")).io.output_reservation_timeout_ms, v.parse::<u32>().unwrap()); }
    for cap in [1, 2, 32, 128] { let c = ok(&format!("io.egress_capacity={cap}")); assert_eq!((c.io.egress_capacity, c.tcp.max_buffer_bytes), (cap, 128 * 1024 * 1024)); }
    let gso = ok("io.gso_max_bytes=65536\nio.gso_max_segments=16");
    assert_eq!((gso.io.gso, gso.tcp.connection.send_ip_payload_limit, gso.tcp.max_buffer_bytes),
        (Some(ntcp::GsoLimits { max_bytes: 65536, max_segments: 16 }), base.tcp.connection.send_ip_payload_limit, base.tcp.max_buffer_bytes));
    for v in [0, 1, 4000, i32::MAX as u32 + 1, u32::MAX] { let c = ok(&format!("socket.notsent_lowat={v}")); assert_eq!(c.socket.notsent_lowat, v); c.validate().unwrap(); }
    for en in [false, true] { let c = ok(&format!("socket.fast_open_client_enabled={en}\n")); assert_eq!(c.socket.fast_open_client_enabled, en); c.validate().unwrap(); }
    assert_eq!(ok("socket.fast_open_client_policy=application-protected\n").socket.fast_open_client_policy, ntcp::FastOpenClientPolicy::ApplicationProtected);
    ok("io.receive_aggregation=false\n");
    let mut af = base.clone();
    (af.io.backend, af.io.next_hop_mac, af.io.receive_aggregation) = (Backend::AfPacket, Some([2, 0, 0, 0, 0, 1]), true);
    assert!(af.validate().is_ok());

    reject_vals(BASE, "io.output_reservation_timeout_ms", &["0", "-1", "+1", "1.5", "4294967296", "", "1 # ms", "1\nio.output_reservation_timeout_ms=2"]);
    reject_vals(BASE, "io.egress_capacity", &["0", "-1", "+1", "1.5", "18446744073709551615"]);
    reject_vals(BASE, "socket.notsent_lowat", &["-1", "+1", "4294967296", "1.0", "0xffffffff", "", "4000\nsocket.notsent_lowat=4000", "0\nsocket.notsent_lowat=1"]);
    reject_vals(BASE, "socket.fast_open_client_enabled", &["0", "1", "TRUE", "false # comment", "false\nsocket.fast_open_client_enabled=true"]);
    reject_vals(BASE, "io.receive_aggregation", &["true", "1", "on", "TRUE", ""]);
    reject_vals(BASE, "socket.fast_open_client_policy", &["true", "cookie-less", "unknown", ""]);
    reject(BASE, &[
        "output_reservation_timeout_ms=1", "notsent_lowat=4000", "tcp.notsent_lowat=4000", "io.notsent_lowat=4000", "socket.unknown=4000",
        "io.gso_max_bytes=65536", "io.gso_max_segments=16", "io.gso_max_bytes=0\nio.gso_max_segments=2", "io.gso_max_bytes=65536\nio.gso_max_segments=1",
        "io.gso_max_bytes=2\nio.gso_max_segments=3", "io.gso_max_bytes=2147483648\nio.gso_max_segments=2",
        "io.gso_max_bytes=-1\nio.gso_max_segments=2", "io.gso_max_bytes=+2\nio.gso_max_segments=2", "io.gso_max_bytes=2\nio.gso_max_segments=2\nio.gso_max_segments=2",
    ]);
    let mut c = base.clone(); c.io.output_reservation_timeout_ms = 0; assert!(c.validate().is_err());
    let mut c = base.clone(); c.io.egress_capacity = 0; assert!(c.validate().is_err());
    for (max_bytes, max_segments) in [(0, 2), (65536, 1), (2, 3), (usize::MAX, 2)] {
        let mut c = base.clone(); c.io.gso = Some(ntcp::GsoLimits { max_bytes, max_segments }); assert!(c.validate().is_err());
    }
}

#[test]
fn tcp_limits_timer_wheel_buffers_and_mss() {
    let base = ok("");
    let c = ok("tcp.max_connections=20000\ntcp.max_listeners=1024\n");
    assert!((c.tcp.max_connections, c.tcp.max_listeners) == (20000, 1024) && c.validate().is_ok());
    for k in ["tcp.max_connections", "tcp.max_listeners"] {
        for v in ["0", "-1", "+5", "many"] { let r = SocketConfig::parse(&format!("{BASE}{k}={v}\n")); assert!(r.is_err() || r.unwrap().validate().is_err()); }
    }
    assert_eq!(base.tcp.timer_wheel, ntcp::TimerWheel::Internet);
    for (v, wheel) in [("datacenter", ntcp::TimerWheel::Datacenter), ("internet", ntcp::TimerWheel::Internet), ("custom:2000,128,10", ntcp::TimerWheel::Custom { tick_ns: 2000, slots: 128, levels: 10 })] {
        let c = ok(&format!("tcp.timer_wheel={v}\n")); assert!(c.tcp.timer_wheel == wheel && c.validate().is_ok());
    }
    reject_vals(BASE, "tcp.timer_wheel", &["", "linux", "custom:", "custom:1000,64", "custom:1000,64,9,1", "custom:-1,64,9", "custom:1000,64,3", "custom:1000,48,12"]);
    assert_eq!(base.tcp.buffers().to_string(), "wmem=4096 65536 4194304 rmem=4096 65536 33554432 mem=67108864 89478485 134217728");
    let c = ok("tcp.wmem=4096 16384 4194304\ntcp.rmem=4096\t131072  33554432\ntcp.mem=1000 2000 3000000\n");
    assert!(c.validate().is_ok() && (c.tcp.connection.send_capacity, c.tcp.connection.receive_capacity) == (16384, 131072));
    assert_eq!(c.tcp.buffers().to_string(), "wmem=4096 16384 4194304 rmem=4096 131072 33554432 mem=1000 2000 3000000");
    reject_vals(BASE, "tcp.wmem", &["4096 65536", "4096 65536 65536 1", "0 65536 65536", "8192 4096 65536", "4096 65536 4096", "4096 65536 1073741824"]);
    reject_vals(BASE, "tcp.rmem", &["4096 65536 1073725441", "4096 -1 65536"]);
    reject_vals(BASE, "tcp.mem", &["1 2", "1 2 x", "2000 2000 3000", "1000 4000 3000"]);
    assert_eq!(base.tcp.connection.advertised_mss, None);
    for v in [1, 600, 1460, u16::MAX] {
        let mut c = ok(&format!("tcp.advertised_mss={v}\n"));
        assert_eq!(c.tcp.connection.advertised_mss, Some(v));
        c.tcp.connection.advertised_mss = None;
        assert_eq!(format!("{c:?}"), format!("{base:?}"));
    }
    reject_vals(BASE, "tcp.advertised_mss", &["0", "65536", "-1", "+600", "none", "600\ntcp.advertised_mss=700"]);
    let mut bad = base; bad.tcp.connection.advertised_mss = Some(0); assert!(bad.validate().is_err());
}

#[test]
fn routes_and_segment_routes() {
    let cfg = ok("route.192.0.2.1.mtu=640\nroute.192.0.2.1.advertised_mss=600\nroute.192.0.2.1.initial_search_low=552\nroute.192.0.2.2.mtu=1400\n");
    assert_eq!(cfg.routes.len(), 2);
    assert_eq!(cfg.routes[0], ("192.0.2.1".parse().unwrap(), ntcp::RoutePolicy { mtu: Some(640), advertised_mss: Some(600), initial_search_low: Some(552), ..Default::default() }));
    assert!(cfg.tcp.connection.pmtud.is_none());
    reject(BASE, &[
        "route.0.0.0.0.mtu=640", "route.127.0.0.1.mtu=640", "route.224.0.0.1.mtu=640", "route.192.0.2.1.mtu=0",
        "route.192.0.2.1.mtu=65536", "route.192.0.2.1.advertised_mss=0", "route.192.0.2.1.mtu=640\nroute.192.0.2.1.initial_search_low=700",
        "route.192.0.2.1.mtu=640\nroute.192.0.2.1.mtu=700", "route.192.0.2.1.unknown=640", "route.192.0.2.1.mtu=+640", "ipv6.srh.2001:db8:d::/48=2001:db8:5::1",
    ]);
    let mut dup = cfg.clone(); dup.routes.push(dup.routes[0]); assert!(dup.validate().is_err());
    let mut cap = cfg; cap.tcp.max_route_policies = 1; assert!(cap.validate().is_err());

    const BASE6: &str = "io.interface=ntcp0\nio.address=2001:db8:1::2\n";
    assert!(SocketConfig::parse(BASE6).unwrap().segment_routes.is_empty());
    let cfg = SocketConfig::parse(&format!("{BASE6}ipv6.srh.2001:db8:d::/48=2001:db8:5::1, 2001:db8:6::1\nipv6.srh.2001:db8:e::9/128=2001:db8:5::1\nroute.2001:db8:d::9.mtu=1400\n")).unwrap();
    let v6 = |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap();
    assert_eq!((cfg.routes.len(), cfg.segment_routes), (1, vec![
        crate::SegmentRoute { destination: "2001:db8:d::/48".parse().unwrap(), segments: vec![v6("2001:db8:5::1"), v6("2001:db8:6::1")] },
        crate::SegmentRoute { destination: "2001:db8:e::9/128".parse().unwrap(), segments: vec![v6("2001:db8:5::1")] },
    ]));
    let max = (0..126).map(|i| format!("2001:db8:100:{i:x}::1")).collect::<Vec<_>>().join(",");
    assert_eq!(SocketConfig::parse(&format!("{BASE6}ipv6.srh.2001:db8:d::/48={max}\n")).unwrap().segment_routes[0].segments.len(), 126);
    reject(BASE6, &[
        "ipv6.srh.2001:db8:d::/48=2001:db8:5::1\nipv6.srh.2001:db8:d::/48=2001:db8:6::1",
        "ipv6.srh.2001:db8:d::/48=2001:db8:5::1\nipv6.srh.2001:db8:d:0::/48=2001:db8:6::1",
        "ipv6.srh.192.0.2.0/24=2001:db8:5::1", "ipv6.srh.fe80::/64=2001:db8:5::1", "ipv6.srh.2001:db8:d::1/48=2001:db8:5::1",
        "ipv6.srh.2001:db8:d::=2001:db8:5::1", "ipv6.srh.2001:db8:d::/+48=2001:db8:5::1",
        "ipv6.srh.2001:db8:d::/48=fe80::1", "ipv6.srh.2001:db8:d::/48=ff02::1", "ipv6.srh.2001:db8:d::/48=::1",
        "ipv6.srh.2001:db8:d::/48=::", "ipv6.srh.2001:db8:d::/48=192.0.2.1", "ipv6.srh.2001:db8:d::/48=2001:db8:5::1,",
        &format!("ipv6.srh.2001:db8:d::/48={max},2001:db8:200::1"),
    ]);
}

#[test]
fn named_ports_and_resolving_io_port() {
    let port_cfg = |name: &str, iface: &str, addr: &str, prefix| PortConfig {
        name: name.into(), interface: iface.into(), address: addr.parse().unwrap(),
        prefix, next_hop_mac: None, gateways: Vec::new(), neighbors: Vec::new(),
    };
    let cfg = ok("io.prefix=24\nport.b.interface=ntcp1\nport.b.address=10.73.1.2\nport.b.prefix=24\nport.c-2.interface=ntcp2\nport.c-2.address=10.73.2.2\n");
    assert_eq!((cfg.io.interface.as_str(), cfg.io.address), ("ntcp0", "10.73.0.2".parse::<IpAddr>().unwrap()));
    assert_eq!(cfg.ports, vec![port_cfg("b", "ntcp1", "10.73.1.2", Some(24)), port_cfg("c-2", "ntcp2", "10.73.2.2", None)]);
    assert!(ok("").ports.is_empty());

    let af = "io.backend=af-packet\nio.interface=eth0\nio.address=10.73.0.2\nio.next_hop_mac=02:00:00:00:00:01\n";
    let af6 = "io.backend=af-packet\nio.interface=eth0\nio.address=2001:db8::2\nio.next_hop_mac=02:00:00:00:00:01\n";
    let v6 = "io.interface=ntcp0\nio.address=fe80::1\n";
    assert_eq!(SocketConfig::parse(&format!("{af}port.b.interface=eth1\nport.b.address=10.73.1.2\nport.b.next_hop_mac=02:00:00:00:00:02\n")).unwrap().ports[0].next_hop_mac, Some([2, 0, 0, 0, 0, 2]));
    assert_eq!(SocketConfig::parse(&format!("{v6}port.b.interface=ntcp1\nport.b.address=fe80::1\n")).unwrap().ports[0].address, "fe80::1".parse::<IpAddr>().unwrap());

    let pb = format!("{BASE}port.b.interface=ntcp1\nport.b.address=10.73.1.2\n");
    reject(&pb, &[
        "io.prefix=24\nport.b.prefix=24\nport.b.gateway.10.80.0.0/16=10.73.1.1",
        "io.prefix=24\nport.b.prefix=24\nport.b.neighbor.10.73.1.1=02:00:00:00:00:0a",
        "port.b.interface=ntcp2", "port.c.interface=ntcp1\nport.c.address=10.73.2.2",
        "port.b.mtu=1400", "port.b.backend=tun", "port.c.interface=ntcp2\nport.c.address=10.73.1.2",
        "port.b.prefix=33", "port.b.next_hop_mac=02:00:00:00:00:02",
        "port.b.prefix=24\nport.b.gateway.10.80.0.0/16=10.74.0.1", "port.b.gateway.10.80.0.0/16=10.73.1.1",
        "port.b.prefix=24\nport.b.gateway.10.80.0.1/16=10.73.1.1", "port.b.prefix=24\nport.b.gateway.10.80.0.0/16=10.73.1.2",
        "port.b.prefix=24\nport.b.gateway.2001:db8::/32=10.73.1.1",
    ]);
    reject(BASE, &[
        "port.b.interface=ntcp0\nport.b.address=10.73.1.2", "port.b.address=10.73.1.2", "port.b.interface=ntcp1",
        "port.b!.interface=ntcp1\nport.b!.address=10.73.1.2", "port..interface=ntcp1", "port.b=ntcp1",
        "port.b.interface=ntcp1\nport.b.address=10.73.0.2", "port.b.interface=nt/cp\nport.b.address=10.73.1.2",
        "port.b.interface=ntcp1\nport.b.address=224.0.0.1", "port.b.interface=ntcp1\nport.b.address=2001:db8::2",
    ]);

    let res_p = SocketConfig::parse(&format!("{af}port.b.interface=eth1\nport.b.address=10.73.1.2\nport.b.prefix=24\nport.b.neighbor.10.73.1.1=02:00:00:00:00:0a\nport.b.gateway.10.80.0.0/16=10.73.1.1\n")).unwrap();
    assert_eq!((res_p.ports[0].next_hop_mac, res_p.ports[0].gateways.len(), &res_p.ports[0].neighbors), (None, 1, &vec![("10.73.1.1".parse().unwrap(), [2, 0, 0, 0, 0, 0xa])]));
    assert_eq!(SocketConfig::parse(&format!("{af6}port.b.interface=eth1\nport.b.address=fe80::1\nport.b.prefix=64\nport.b.gateway.2001:db8:5::/48=fe80::fe\n")).unwrap().ports[0].gateways.len(), 1);
    let io_res = SocketConfig::parse("io.backend=af-packet\nio.interface=eth0\nio.address=10.73.0.2\nio.prefix=24\n").unwrap();
    assert!(io_res.io.resolves() && io_res.io.gateways.is_empty());

    let io_af = "io.backend=af-packet\nio.interface=eth0\nio.address=10.73.1.2\nio.prefix=24\n";
    let io_cfg = SocketConfig::parse(&format!("{io_af}io.neighbor.10.73.1.1=02:00:00:00:00:0a\nio.gateway.10.80.0.0/16=10.73.1.1\n")).unwrap();
    assert_eq!((io_cfg.io.next_hop_mac, &io_cfg.io.neighbors, &io_cfg.io.gateways), (
        None, &vec![("10.73.1.1".parse().unwrap(), [2, 0, 0, 0, 0, 0xa])],
        &vec![("10.80.0.0/16".parse().unwrap(), "10.73.1.1".parse().unwrap())],
    ));
    let io_af6 = "io.backend=af-packet\nio.interface=eth0\nio.address=fe80::1\nio.prefix=64\n";
    assert_eq!(SocketConfig::parse(&format!("{io_af6}io.gateway.2001:db8:5::/48=fe80::fe\n")).unwrap().io.gateways.len(), 1);
    for (p, base) in [("port.b", format!("{af}port.b.interface=eth1\nport.b.address=10.73.1.2\nport.b.prefix=24\n")), ("io", io_af.into())] {
        for tmpl in [
            "{p}.neighbor.10.74.0.1=02:00:00:00:00:0a\n{p}.gateway.10.80.0.0/16=10.74.0.1",
            "{p}.neighbor.10.73.1.1=02:00:00:00:00:0a\n{p}.gateway.10.80.0.1/16=10.73.1.1",
            "{p}.gateway.10.80.0.0/16=10.73.1.2", "{p}.gateway.10.80.0.0/16=10.73.1.1",
            "{p}.neighbor.10.73.1.1=02:00:00:00:00:0a\n{p}.gateway.2001:db8::/32=10.73.1.1",
            "{p}.neighbor.10.73.1.1=02:00:00:00:00:0a\n{p}.gateway.10.80.0.0/16=10.73.1.1\n{p}.gateway.10.80.0.0/16=10.73.1.3",
            "{p}.neighbor.10.74.0.1=02:00:00:00:00:0a", "{p}.neighbor.10.73.1.2=02:00:00:00:00:0a",
            "{p}.neighbor.10.73.1.255=02:00:00:00:00:0a", "{p}.neighbor.10.73.1.1=01:00:5e:00:00:01",
            "{p}.neighbor.10.73.1.1=00:00:00:00:00:00",
            "{p}.neighbor.10.73.1.1=02:00:00:00:00:0a\n{p}.neighbor.10.73.1.1=02:00:00:00:00:0b",
            "{p}.neighbor.10.73.1.1=nonsense", "{p}.gateway.nonsense=10.73.1.1",
            "{p}.next_hop_mac=02:00:00:00:00:02\n{p}.neighbor.10.73.1.1=02:00:00:00:00:0a",
            "{p}.next_hop_mac=02:00:00:00:00:02\n{p}.neighbor.10.73.1.1=02:00:00:00:00:0a\n{p}.gateway.10.80.0.0/16=10.73.1.1",
        ] { assert!(SocketConfig::parse(&format!("{base}{}\n", tmpl.replace("{p}", p))).is_err(), "{p}: {tmpl}"); }
    }
    reject("", &[
        &format!("{v6}port.b.interface=ntcp1\nport.b.address=2001:db8:1::2\nport.b.prefix=64\nport.b.gateway.2001:db8:5::/48=fe80::fe"),
        &format!("{af}port.b.interface=eth1\nport.b.address=10.73.1.2\nport.b.prefix=24\nport.b.next_hop_mac=02:00:00:00:00:02\nport.b.gateway.10.80.0.0/16=10.73.1.1"),
        "io.backend=af-packet\nio.interface=eth0\nio.address=10.73.0.2", "io.backend=af-packet\nio.interface=eth0\nio.address=fe80::1",
        &format!("{af6}port.b.interface=eth1\nport.b.address=fe80::1"),
        &format!("{af6}port.b.interface=eth1\nport.b.address=fe80::1\nport.b.neighbor.fe80::fe=02:00:00:00:00:0a"),
        &format!("{io_af6}io.neighbor.fe80::fe=02:00:00:00:00:0a"),
        "io.interface=ntcp0\nio.address=10.73.1.2\nio.prefix=24\nio.neighbor.10.73.1.1=02:00:00:00:00:0a\nio.gateway.10.80.0.0/16=10.73.1.1",
        "io.interface=ntcp0\nio.address=2001:db8::2\nio.gateway.2001:db8:5::/48=fe80::fe",
        &format!("{io_af6}ipv6.srh.2001:db8:9::/48=2001:db8:7::1"),
    ]);
    assert!(SocketConfig::parse(&format!("{af6}ipv6.srh.2001:db8:9::/48=2001:db8:7::1\n")).is_ok());

    let mut cfg = ok("");
    cfg.ports = vec![port_cfg("b", "ntcp1", "10.73.1.2", None), port_cfg("b", "ntcp2", "10.73.2.2", None)];
    assert!(cfg.validate().is_err());
    cfg.ports[1].name = "c".into();
    cfg.validate().unwrap();
}
