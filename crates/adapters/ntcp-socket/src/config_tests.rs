// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::run_child;
use crate::{ChildTest, TestDir};

const BASE: &str = "io.interface=ntcp0\nio.address=10.73.0.2\ntcp.mem=67108864 89478485 134217728\n";
const MEM: &str = "tcp.mem=67108864 89478485 134217728\n";
const UNMANAGED: &str = "socket.fast_open_managed_keys=false\n";
const HOUR: u64 = 3_600_000_000;

/// What a file with `MEM` and nothing else about TCP gives.
fn with_mem(address: &str) -> SocketConfig { let mut c = SocketConfig::new("ntcp0", address.parse::<IpAddr>().unwrap(), 128 << 20); (c.tcp.buffer_low_bytes, c.tcp.buffer_pressure_bytes) = (Some(64 << 20), Some((128 << 20) * 2 / 3)); c }
fn ok(s: &str) -> SocketConfig { SocketConfig::parse(&format!("{BASE}{s}")).unwrap() }
fn reject(base: &str, cases: &[&str]) { for c in cases { assert!(SocketConfig::parse(&format!("{base}{c}\n")).is_err(), "{c}"); } }
fn reject_vals(base: &str, key: &str, vals: &[&str]) { for v in vals { assert!(SocketConfig::parse(&format!("{base}{key}={v}\n")).is_err(), "{key}={v}"); } }
fn this_boot() -> (ntcp_clock::BootId, u64) { let mut c = ntcp_clock::TransportClock::new().unwrap(); let now = c.sample().unwrap().ticks; (c.characterization().boot_id, now) }
fn other_boot(boot: ntcp_clock::BootId) -> String { let t = boot.to_string(); format!("{}{}", if t.starts_with('0') { '1' } else { '0' }, &t[1..]) }
fn lease_lines(b: impl std::fmt::Display, nb: u64, i: u64, a: u64) -> String { format!("socket.fast_open_key_boot_id={b}\nsocket.fast_open_key_not_before_us={nb}\nsocket.fast_open_key_issue_until_us={i}\nsocket.fast_open_key_accept_until_us={a}\n") }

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
    let ((boot, now), parse) = (this_boot(), |l: String| SocketConfig::parse(&format!("{BASE}{UNMANAGED}{l}")));
    let (issue, accept) = (now + HOUR, now + 2 * HOUR);
    let (cfg, unnamed) = (parse(lease_lines(boot, now, issue, accept)).unwrap(), lease_lines(boot, now, issue, accept).split_once('\n').unwrap().1.to_string());
    parse(lease_lines(boot, now - 2, now - 1, accept)).unwrap();
    for bad in [unnamed, format!("socket.fast_open_key_boot_id={boot}\n"), lease_lines(other_boot(boot), now, issue, accept), lease_lines("x", now, issue, accept), lease_lines(boot.to_string().to_uppercase().replace('-', "_"), now, issue, accept), lease_lines(boot, now - 2, now - 1, now), lease_lines(boot, now + HOUR, issue + 1, accept), lease_lines(boot, 10, 110, 210)] { assert!(parse(bad).is_err()); }
    cfg.check_fast_open_leases(boot, accept - 1).unwrap();
    assert!(cfg.check_fast_open_leases(boot, accept).is_err() && cfg.check_fast_open_leases(ntcp_clock::BootId::parse(&other_boot(boot)).unwrap(), now).is_err());
}

#[test]
fn fast_open_cookie_lifetime_and_key_leases() {
    let ((boot, now), id) = (this_boot(), |b| format!("socket.fast_open_key_boot_id={b}"));
    let (issue, accept) = (now + HOUR, now + 2 * HOUR);
    let lease = lease_lines(boot, now, issue, accept);
    let cfg = ok(&format!("{UNMANAGED}socket.fast_open_cookie_lifetime_us=100\n{lease}"));
    assert_eq!((cfg.fast_open_managed_keys, cfg.fast_open_cookie_lifetime.as_micros(), cfg.fast_open_key_boot_id, cfg.fast_open_key_lease.unwrap()), (Some(false), 100, Some(boot), ntcp::FastOpenKeyLease { not_before: now, issue_until: issue, accept_until: accept, units_per_second: 1_000_000 }));
    for s in ["socket.fast_open_cookie_lifetime_us=0".into(), "socket.fast_open_cookie_lifetime_us=18446744073709551615".into(), "socket.fast_open_managed_keys=1".into(), format!("{}\nsocket.fast_open_key_issue_until_us={issue}", id(boot)), format!("{}\nsocket.fast_open_key_issue_until_us={issue}\nsocket.fast_open_key_accept_until_us={}", id(boot), issue - 1), format!("socket.fast_open_managed_keys=true\n{lease}")] { assert!(SocketConfig::parse(&format!("{BASE}{s}")).is_err(), "{s}"); }
    #[cfg(feature = "tfo-linux-cookie")]
    {
        const RAW: &str = "socket.fast_open_cookie=linux-siphash24\nsocket.fast_open_key=00112233445566778899aabbccddeeff\n";
        let primary = lease_lines(boot, now, issue, issue);
        for s in ["", UNMANAGED] { assert!(SocketConfig::parse(&format!("{BASE}{RAW}{s}")).is_err()); ok(&format!("{RAW}{s}{primary}")); }
        (ok(&format!("{RAW}socket.fast_open_managed_keys=true\n")), ok(UNMANAGED));
        let key = |n: &str, h: &str, (f, i, a): (u64, u64, u64)| format!("socket.fast_open_key.{n}={h}\nsocket.fast_open_key.{n}.not_before_us={f}\nsocket.fast_open_key.{n}.issue_until_us={i}\nsocket.fast_open_key.{n}.accept_until_us={a}\n");
        let (a, b, live, next, bid) = ("0102030405060708090a0b0c0d0e0f10", "1112131415161718191a1b1c1d1e1f20", (now, issue, issue), (issue, accept, accept), format!("{}\n", id(boot)));
        let cfg = ok(&format!("{RAW}{primary}{}{}", key("next", a, live), key("later", b, next)));
        assert_eq!((cfg.fast_open_keys.len(), &cfg.fast_open_keys[0].key, cfg.fast_open_keys[1].lease.not_before), (2, &ntcp::LinuxSipHash24Key::new(core::array::from_fn(|i| i as u8 + 1)), issue));
        ok(&format!("{bid}{}", key("next", a, live)));
        for s in [key("next", a, live), format!("{bid}{}", key("next", a, (now - 2, now - 1, now))), format!("{bid}{}", key("next", "short", live)), format!("{bid}socket.fast_open_key.next={a}\n"), format!("{bid}{}socket.fast_open_key.next.other=1\n", key("next", a, live)), format!("{bid}{}{}", key("x", a, live), key("y", a, next)), format!("{RAW}{primary}{}", key("next", "00112233445566778899aabbccddeeff", live))] { assert!(SocketConfig::parse(&format!("{BASE}{s}")).is_err(), "{s}"); }
    }
    #[cfg(not(feature = "tfo-linux-cookie"))]
    assert!(SocketConfig::parse(&format!("{BASE}socket.fast_open_key.next=0102030405060708090a0b0c0d0e0f10\n")).is_err());
}

#[test]
fn parser_defaults_options_limits_and_typed_validation() {
    let base = ok("");
    assert_eq!(format!("{base:?}"), format!("{:?}", with_mem("10.73.0.2")));
    let base_v6 = SocketConfig::parse(&format!("io.interface=ntcp0\nio.address=2001:db8::1\n{MEM}")).unwrap();
    assert_eq!(base_v6.tcp.connection.send_ip_payload_limit, 1460);
    assert_eq!(format!("{base_v6:?}"), format!("{:?}", with_mem("2001:db8::1")));
    assert_eq!(SocketConfig::parse(&format!(" # comment\n\n {BASE}io.prefix = 24\n")).unwrap().io.prefix, Some(24));
    assert_eq!((base.tcp.max_connections, base.tcp.max_listeners, base.tcp.max_buffer_bytes, base.io.egress_capacity, base.io.output_reservation_timeout_ms, base.socket.notsent_lowat, base.socket.fast_open_client_enabled, base.socket.fast_open_client_policy), (512, 512, 128 * 1024 * 1024, 32, 1000, u32::MAX, true, ntcp::FastOpenClientPolicy::RequireCookie));
    assert_eq!(
        (
            base.tcp.reuse_time_wait, base.tcp.syn_cookies, base.tcp.hop_limit,
            base.tcp.connection.congestion_algorithm, base.tcp.connection.cubic_hystart, base.tcp.connection.cubic_fast_convergence,
            base.tcp.connection.recovery_algorithm, base.tcp.connection.initial_window,
            base.tcp.connection.sack, base.tcp.connection.rack, base.tcp.connection.tlp,
        ),
        (
            true, ntcp::SynCookies::Overflow, 64,
            ntcp::CongestionAlgorithm::Cubic, true, true,
            ntcp::RecoveryAlgorithm::NewReno, ntcp::InitialWindow::Iw10,
            true, true, true,
        ),
    );
    assert_eq!(
        (
            base.tcp.connection.prr, base.tcp.connection.prr_pacing, base.tcp.connection.timestamps,
            base.tcp.connection.ecn, base.tcp.connection.ecn_initiate, base.tcp.connection.accecn,
            base.tcp.connection.abe, base.tcp.connection.frto, base.tcp.connection.dsack_undo,
            base.tcp.connection.ratelimited_increase,
        ),
        (true, false, true, true, false, false, false, true, true, true),
    );
    assert_eq!(
        (
            base.tcp.connection.rto_min_us, base.tcp.connection.adaptive_ack,
            base.tcp.connection.delayed_ack_us, base.tcp.connection.time_wait_us,
        ),
        (200_000, true, 200_000, 60_000_000),
    );
    let custom_tcp = ok("tcp.congestion=reno\ntcp.cubic_hystart=false\ntcp.cubic_fast_convergence=false\ntcp.recovery=reno\ntcp.initial_window=rfc5681\ntcp.sack=false\ntcp.rack=false\ntcp.tlp=false\ntcp.prr=false\ntcp.timestamps=false\ntcp.adaptive_ack=false\ntcp.delayed_ack_us=0\ntcp.ecn=active\ntcp.abe=true\ntcp.frto=false\ntcp.dsack_undo=false\ntcp.ratelimited_increase=false\ntcp.rto_min_us=1000000\ntcp.time_wait_us=120000000\ntcp.reuse_time_wait=false\ntcp.syn_cookies=always\ntcp.hop_limit=42\n");
    assert_eq!(
        (
            custom_tcp.tcp.reuse_time_wait, custom_tcp.tcp.syn_cookies, custom_tcp.tcp.hop_limit,
            custom_tcp.tcp.connection.congestion_algorithm, custom_tcp.tcp.connection.cubic_hystart, custom_tcp.tcp.connection.cubic_fast_convergence,
            custom_tcp.tcp.connection.recovery_algorithm, custom_tcp.tcp.connection.initial_window,
            custom_tcp.tcp.connection.sack, custom_tcp.tcp.connection.rack, custom_tcp.tcp.connection.tlp,
        ),
        (
            false, ntcp::SynCookies::Always, 42,
            ntcp::CongestionAlgorithm::Reno, false, false,
            ntcp::RecoveryAlgorithm::Reno, ntcp::InitialWindow::Rfc5681,
            false, false, false,
        ),
    );
    assert_eq!(
        (
            custom_tcp.tcp.connection.prr, custom_tcp.tcp.connection.timestamps,
            custom_tcp.tcp.connection.ecn, custom_tcp.tcp.connection.ecn_initiate, custom_tcp.tcp.connection.accecn,
            custom_tcp.tcp.connection.abe, custom_tcp.tcp.connection.frto, custom_tcp.tcp.connection.dsack_undo,
            custom_tcp.tcp.connection.ratelimited_increase,
        ),
        (false, false, true, true, false, true, false, false, false),
    );
    assert_eq!(
        (
            custom_tcp.tcp.connection.rto_min_us, custom_tcp.tcp.connection.adaptive_ack,
            custom_tcp.tcp.connection.delayed_ack_us, custom_tcp.tcp.connection.time_wait_us,
        ),
        (1_000_000, false, 0, 120_000_000),
    );
    let ecn_off = ok("tcp.ecn=off\n");
    assert_eq!((ecn_off.tcp.connection.ecn, ecn_off.tcp.connection.ecn_initiate, ecn_off.tcp.connection.accecn), (false, false, false));
    let ecn_passive = ok("tcp.ecn=passive\n");
    assert_eq!((ecn_passive.tcp.connection.ecn, ecn_passive.tcp.connection.ecn_initiate, ecn_passive.tcp.connection.accecn), (true, false, false));
    let ecn_accecn = ok("tcp.ecn=accecn\n");
    assert_eq!((ecn_accecn.tcp.connection.ecn, ecn_accecn.tcp.connection.ecn_initiate, ecn_accecn.tcp.connection.accecn), (true, true, true));
    let ecn_accecn_passive = ok("tcp.ecn=accecn-passive\n");
    assert_eq!((ecn_accecn_passive.tcp.connection.ecn, ecn_accecn_passive.tcp.connection.ecn_initiate, ecn_accecn_passive.tcp.connection.accecn), (true, false, true));
    assert_eq!(ok("tcp.syn_cookies=off\n").tcp.syn_cookies, ntcp::SynCookies::Off);
    assert_eq!(ok("tcp.syn_cookies=overflow\n").tcp.syn_cookies, ntcp::SynCookies::Overflow);
    assert_eq!(ok("tcp.syn_cookies=always\n").tcp.syn_cookies, ntcp::SynCookies::Always);
    let own_mem = BASE.strip_suffix(MEM).unwrap();
    let paced = SocketConfig::parse(&format!("{own_mem}{}", "io.backend=af-packet\nio.next_hop_mac=02:00:00:00:00:01\nio.receive_aggregation=true\nio.gso_max_bytes=65536\nio.gso_max_segments=16\ntcp.pacing=true\ntcp.pacing_gain_percent=150\ntcp.pacing_max_bytes_per_second=18446744073709551615\ntcp.pacing_burst_segments=3\ntcp.pacing_initial_window_burst=false\ntcp.max_connections=20000\ntcp.max_listeners=1024\ntcp.timer_wheel=custom:2000,128,10\ntcp.wmem=4096 16384 4194304\ntcp.rmem=4096\t131072  33554432\ntcp.mem=1000 2000 3000000\ntcp.advertised_mss=600\nsocket.notsent_lowat=4000\nsocket.fast_open_client_enabled=false\nsocket.fast_open_client_policy=application-protected\n")).unwrap();
    assert_eq!(paced.tcp.connection.pacing.unwrap(), ntcp::PacingConfig { rate_gain_percent: 150, max_bytes_per_second: Some(u64::MAX), max_burst_segments: 3, initial_window_burst: false });
    assert_eq!((paced.io.gso, paced.tcp.max_connections, paced.tcp.max_listeners, paced.tcp.timer_wheel, paced.tcp.connection.advertised_mss, paced.socket.notsent_lowat, paced.socket.fast_open_client_enabled, paced.socket.fast_open_client_policy, paced.tcp.buffers().to_string().as_str()), (Some(ntcp::GsoLimits { max_bytes: 65536, max_segments: 16 }), 20000, 1024, ntcp::TimerWheel::Custom { tick_ns: 2000, slots: 128, levels: 10 }, Some(600), 4000, false, ntcp::FastOpenClientPolicy::ApplicationProtected, "wmem=4096 16384 4194304 rmem=4096 131072 33554432 mem=1000 2000 3000000"));
    for en in ["true", "false"] { for s in [format!("tcp.pacing_gain_percent=150\ntcp.pacing={en}"), format!("tcp.pacing={en}\ntcp.pacing_gain_percent=150")] { assert_eq!(SocketConfig::parse(&format!("{BASE}{s}")).is_ok(), en == "true"); } }
    reject(BASE, &["unknown=x", "io.interface=other", "io.prefix=33", "tcp.pacing=1", "tcp.pacing_initial_window_burst=false", "tcp.pacing=true # inline", "[section]", "io.backend=native", "io.next_hop_mac=02:00:00:00:00:01", "io.backend=af-packet\nio.next_hop_mac=00:00:00:00:00:00", "io.backend=af-packet\nio.next_hop_mac=01:00:00:00:00:01", "tcp.pacing=true\ntcp.pacing_gain_percent=0", "tcp.pacing=true\ntcp.pacing_burst_segments=4294967295", "io.gso_max_bytes=65536", "io.gso_max_bytes=2\nio.gso_max_segments=3", "io.gso_max_bytes=65536\nio.gso_max_segments=1", "io.receive_aggregation=true", "backend=1", "notsent_lowat=4000", "socket.unknown=1", "tcp.rack=false", "tcp.sack=false", "tcp.delayed_ack_us=0"]);
    for (k, vs) in [("io.output_reservation_timeout_ms", &["0", "-1", "4294967296", "1\nio.output_reservation_timeout_ms=2"][..]), ("io.egress_capacity", &["0", "-1", "18446744073709551615"]), ("socket.notsent_lowat", &["-1", "4294967296", "0\nsocket.notsent_lowat=1"]), ("socket.fast_open_client_enabled", &["1", "TRUE"]), ("socket.fast_open_client_policy", &["cookie-less", "unknown"]), ("tcp.timer_wheel", &["linux", "custom:1000,64", "custom:1000,48,12"]), ("tcp.wmem", &["4096 65536", "8192 4096 65536", "4096 65536 1073741824"]), ("tcp.rmem", &["4096 65536 1073725441"]), ("tcp.advertised_mss", &["0", "65536", "600\ntcp.advertised_mss=700"]), ("tcp.congestion", &["bbr", "CUBIC"]), ("tcp.cubic_hystart", &["1"]), ("tcp.cubic_fast_convergence", &["yes"]), ("tcp.recovery", &["sack", "NewReno"]), ("tcp.initial_window", &["iw4", "10"]), ("tcp.sack", &["0"]), ("tcp.rack", &["1"]), ("tcp.tlp", &["0"]), ("tcp.prr", &["1"]), ("tcp.timestamps", &["1"]), ("tcp.adaptive_ack", &["1"]), ("tcp.delayed_ack_us", &["500000", "-1"]), ("tcp.ecn", &["true", "accecn-active", "none"]), ("tcp.abe", &["1", "yes"]), ("tcp.frto", &["0"]), ("tcp.dsack_undo", &["1"]), ("tcp.ratelimited_increase", &["0"]), ("tcp.rto_min_us", &["0", "60000001"]), ("tcp.time_wait_us", &["0", "-1"]), ("tcp.reuse_time_wait", &["1"]), ("tcp.syn_cookies", &["0", "1", "2", "on", "OVERFLOW"]), ("tcp.hop_limit", &["0", "256", "-1"])] { reject_vals(BASE, k, vs); }
    reject_vals(own_mem, "tcp.mem", &["1 2", "2000 2000 3000"]);
    reject(MEM, &["io.interface=ntcp0", "io.address=10.73.0.2", "io.interface=ntcp0\nio.address=127.0.0.1", "io.interface=ntcp0\nio.address=224.0.0.1"]);
    let invalid: &[fn(&mut SocketConfig)] = &[|c| c.tcp.connection.pacing = Some(ntcp::PacingConfig { max_burst_segments: u32::MAX, ..Default::default() }), |c| c.tcp.connection.timebase.units_per_second = 1_000_000_000, |c| c.tcp.connection.send_ip_payload_limit = 65516, |c| c.tcp.ipv4_options_enabled = true, |c| c.tcp.max_connections = 0, |c| c.tcp.max_listeners = 0, |c| c.tcp.preallocate_connections = 513, |c| { let t = &mut c.tcp; (t.preallocate_connections, t.max_buffer_bytes, t.buffer_low_bytes, t.buffer_pressure_bytes) = (1, 1, None, None); }, |c| c.tcp.connection.send_capacity = 0, |c| c.tcp.connection.rto_min_us = 0, |c| { c.tcp.connection.rack = false; c.tcp.connection.tlp = true; }, |c| { c.tcp.connection.ecn = false; c.tcp.connection.accecn = true; }, |c| c.tcp.dscp = 64, |c| c.tcp.hop_limit = 0, |c| c.tcp.connection.keepalive = Some(ntcp::KeepaliveConfig { idle_us: 1, ..Default::default() }), |c| c.tcp.connection.keepalive = Some(ntcp::KeepaliveConfig { send_garbage: true, ..Default::default() }), |c| c.io.output_reservation_timeout_ms = 0, |c| c.io.egress_capacity = 0, |c| c.io.gso = Some(ntcp::GsoLimits { max_bytes: 2, max_segments: 3 }), |c| c.tcp.connection.advertised_mss = Some(0)];
    for mutate in invalid { let mut c = base.clone(); mutate(&mut c); assert!(c.validate().is_err(), "{c:?}"); }
}

#[test]
fn bounded_regular_utf8_file() {
    let (dir, mut exact) = (TestDir::new(&format!("ntcp-config-{}", std::process::id())), format!("{BASE}#"));
    let path = dir.join("config");
    std::fs::write(&path, BASE).unwrap();
    assert_eq!(format!("{:?}", SocketConfig::from_file(&path).unwrap()), format!("{:?}", ok("")));
    (std::fs::write(&path, [0xff]).unwrap(), assert_eq!(SocketConfig::from_file(&path).unwrap_err().kind(), io::ErrorKind::InvalidInput));
    exact.push_str(&"x".repeat(MAX_FILE_BYTES - exact.len()));
    (std::fs::write(&path, &exact).unwrap(), assert!(SocketConfig::from_file(&path).is_ok()), exact.push('x'), std::fs::write(&path, &exact).unwrap());
    assert!(SocketConfig::from_file(&path).is_err() && SocketConfig::parse(&exact).is_err());
    std::fs::remove_file(&path).unwrap();
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    assert!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0 && SocketConfig::from_file(&path).unwrap_err().kind() == io::ErrorKind::InvalidInput);
    (std::fs::remove_file(&path).unwrap(), assert!(SocketConfig::from_file(std::env::temp_dir()).is_err() && SocketConfig::from_file(&path).unwrap_err().kind() == io::ErrorKind::NotFound));
}

#[test]
fn selection_subprocess() {
    const CHILD: &str = "NTCP_CONFIG_TEST_CHILD";
    let Ok(scenario) = std::env::var(CHILD) else {
        let dir = TestDir::new(&format!("ntcp-selection-{}", std::process::id()));
        for s in ["native", "typed", "invalid", "missing", "malformed", "file", "race", "configure-race", "fork", "reentrant"] {
            let (path, mut cmd) = (dir.join("config"), std::process::Command::new(std::env::current_exe().unwrap()));
            cmd.args(["--exact", "config::tests::selection_subprocess", "--nocapture"]).env(CHILD, s).env_remove("NTCP_SOCKET_CONFIG");
            if matches!(s, "missing" | "malformed" | "file") { if s != "missing" { std::fs::write(&path, if s == "file" { BASE } else { "invalid" }).unwrap(); } cmd.env("NTCP_SOCKET_CONFIG", &path); }
            for k in ["BACKEND", "TUN", "IFACE", "ADDR", "PREFIX", "NEXT_HOP_MAC", "PACING"] { cmd.env(format!("NTCP_SOCKET_{k}"), "invalid"); }
            assert!(cmd.child_passed(), "{s}");
            if matches!(s, "malformed" | "file") { std::fs::remove_file(&path).unwrap(); }
        }
        return;
    };
    let (config, classify) = (ok(""), || crate::ntcp_boundary_socket(libc::AF_INET, libc::SOCK_STREAM));
    let already = |c| assert_eq!(crate::configure(c).unwrap_err().raw_os_error(), Some(libc::EALREADY));
    match scenario.as_str() {
        "native" => { assert_eq!(classify(), 0); let fd = unsafe { crate::socket(libc::AF_INET, libc::SOCK_STREAM, 0) }; assert!(fd >= 0 && crate::ntcp_boundary_fd(fd) == 0); unsafe { libc::syscall(libc::SYS_close, fd); } already(config); }
        "file" => { assert_eq!(classify(), 1); assert_eq!(format!("{:?}", crate::CONFIG.get().unwrap().as_ref().unwrap().as_ref().unwrap()), format!("{config:?}")); already(config); }
        "typed" => { crate::configure(config.clone()).unwrap(); assert_eq!(classify(), 1); already(config); }
        "configure-race" => {
            let b = std::sync::Arc::new(std::sync::Barrier::new(8));
            let ts: Vec<_> = (0..8).map(|_| { let (b, c) = (b.clone(), config.clone()); std::thread::spawn(move || { b.wait(); crate::configure(c) }) }).collect();
            let wins = ts.into_iter().map(|t| t.join().unwrap()).filter(|r| match r { Ok(()) => true, Err(e) => { assert_eq!(e.raw_os_error(), Some(libc::EALREADY)); false } }).count();
            assert_eq!((wins, classify()), (1, 1));
        }
        "fork" => {
            crate::PID.store(std::process::id() as i32, std::sync::atomic::Ordering::Release);
            let ((rtx, rrx), (dtx, drx)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
            let t = std::thread::spawn(move || { crate::CONFIG.get_or_init(|| { rtx.send(()).unwrap(); drx.recv().unwrap(); Ok(Some(config)) }); });
            rrx.recv().unwrap();
            let pid = unsafe { libc::syscall(libc::SYS_fork) };
            assert!(pid >= 0);
            if pid == 0 { unsafe { libc::syscall(libc::SYS_exit_group, i32::from(!(classify() == -1 && crate::errno() == libc::EOWNERDEAD))); } unreachable!(); }
            let mut status = 0;
            assert_eq!((unsafe { libc::waitpid(pid as i32, &mut status, 0) }, status), (pid as i32, 0));
            (dtx.send(()).unwrap(), t.join().unwrap());
        }
        "reentrant" => {
            crate::DEPTH.with(|d| d.set(1));
            assert_eq!((classify(), crate::errno()), (-1, libc::EDEADLK));
            crate::DEPTH.with(|d| d.set(0));
            let old = crate::set_internal(true);
            assert_eq!(crate::configure(config.clone()).unwrap_err().raw_os_error(), Some(libc::EDEADLK));
            (crate::set_internal(old), assert!(crate::CONFIG.get().is_none()), crate::configure(config).unwrap());
        }
        "invalid" => {
            let mut bad = config.clone();
            bad.tcp.connection.pacing = Some(ntcp::PacingConfig { rate_gain_percent: 0, ..Default::default() });
            assert_eq!(crate::configure(bad).unwrap_err().kind(), io::ErrorKind::InvalidInput);
            assert_eq!((classify(), unsafe { crate::socket(libc::AF_INET, libc::SOCK_STREAM, 0) }, crate::errno()), (-1, -1, libc::EINVAL));
            already(config);
        }
        "missing" | "malformed" => { let exp = if scenario == "missing" { libc::ENOENT } else { libc::EINVAL }; for _ in 0..2 { assert_eq!((unsafe { crate::socket(libc::AF_INET, libc::SOCK_STREAM, 0) }, crate::errno()), (-1, exp)); } already(config); }
        "race" => {
            let b = std::sync::Arc::new(std::sync::Barrier::new(2));
            let t = std::thread::spawn({ let b = b.clone(); move || { b.wait(); crate::configure(config) } });
            b.wait();
            let (managed, cfg) = (classify(), t.join().unwrap());
            match managed { 0 => assert_eq!(cfg.unwrap_err().raw_os_error(), Some(libc::EALREADY)), 1 => cfg.unwrap(), _ => panic!() }
            assert_eq!(classify(), managed);
        }
        _ => unreachable!(),
    }
}

#[test]
fn a_file_without_a_memory_limit_is_refused_by_name() {
    let error = SocketConfig::parse("io.interface=ntcp0\nio.address=10.73.0.2\n").expect_err("no limit was given");
    let (reason, new) = (error.to_string(), SocketConfig::new("ntcp0", Ipv4Addr::new(10, 73, 0, 2), 12_345).tcp);
    assert!(error.kind() == io::ErrorKind::InvalidInput && new.max_buffer_bytes == 12_345);
    let sizes = format!("({} MiB and {} MiB)", new.connection.receive_capacity_max >> 20, new.connection.send_capacity_max >> 20);
    for part in ["tcp.mem", "tcp.rmem", "tcp.wmem", &sizes, &format!("({} if not set)", new.max_connections)] { assert!(reason.contains(part), "{part}: {reason}"); }
}

// The program behind the preload sees only the errno.
#[test]
fn a_refused_file_gives_its_reason_on_stderr_once() {
    const CHILD: &str = "NTCP_CONFIG_REASON_CHILD";
    if let Ok(refused) = std::env::var(CHILD) {
        for _ in 0..2 {
            if refused == "false" { assert_eq!(crate::ntcp_boundary_socket(libc::AF_INET, libc::SOCK_STREAM), 1); }
            else { assert_eq!((unsafe { crate::socket(libc::AF_INET, libc::SOCK_STREAM, 0) }, crate::errno()), (-1, libc::EINVAL)); }
        }
        return;
    }
    let dir = TestDir::new(&format!("ntcp-config-reason-{}", std::process::id()));
    let path = dir.join("config");
    for (text, reason) in [(BASE.strip_suffix(MEM).unwrap(), Some(no_memory_limit())), (&format!("{BASE}unknown=x\n"), Some(invalid())), (BASE, None)] {
        std::fs::write(&path, text).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "config::tests::a_refused_file_gives_its_reason_on_stderr_once", "--nocapture"])
            .env(CHILD, reason.is_some().to_string()).env("NTCP_SOCKET_CONFIG", &path).output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        let lines: Vec<_> = stderr.lines().filter(|l| l.starts_with("ntcp: ")).map(String::from).collect();
        assert_eq!(lines, Vec::from_iter(reason.map(|r| format!("ntcp: NTCP_SOCKET_CONFIG: {r}"))), "{text}");
    }
}

#[test]
fn a_stderr_that_takes_nothing_leaves_the_errno_and_the_program_alone() {
    const CHILD: &str = "NTCP_CONFIG_STDERR_CHILD";
    let Ok(stderr) = std::env::var(CHILD) else {
        let dir = TestDir::new(&format!("ntcp-config-stderr-{}", std::process::id()));
        let path = dir.join("config");
        std::fs::write(&path, "invalid").unwrap();
        for s in ["full device", "no reader", "no reader, SIGPIPE pending", "full pipe", "closed"] {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "config::tests::a_stderr_that_takes_nothing_leaves_the_errno_and_the_program_alone", "--nocapture"]);
            assert!(cmd.env(CHILD, s).env("NTCP_SOCKET_CONFIG", &path).child_passed(), "{s}");
        }
        return;
    };
    let pending = stderr.ends_with("pending");
    unsafe {
        use libc::*;
        // A write that blocks ends the child.
        alarm(20);
        let (mut pipe, full) = ([0i32; 2], std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap());
        assert_eq!(syscall(SYS_pipe2, pipe.as_mut_ptr(), O_CLOEXEC), 0);
        let end = if stderr == "full device" { std::os::fd::AsRawFd::as_raw_fd(&full) } else { pipe[1] };
        if stderr == "full pipe" { assert_eq!((syscall(SYS_fcntl, end, F_SETPIPE_SZ, 4096), syscall(SYS_write, end, [0u8; 4096].as_ptr(), 4096)), (4096, 4096)); } else { syscall(SYS_close, pipe[0]); }
        if stderr == "closed" { syscall(SYS_close, 2); } else { assert_eq!(syscall(SYS_dup3, end, 2, 0), 2); }
        // Rust's runtime ignores SIGPIPE, a program behind the preload usually doesn't.
        assert_ne!(signal(SIGPIPE, SIG_DFL), SIG_ERR);
        let [mut sigpipe, mut mask, mut left]: [sigset_t; 3] = std::mem::zeroed();
        (sigemptyset(&mut sigpipe), sigaddset(&mut sigpipe, SIGPIPE));
        if pending { assert_eq!((pthread_sigmask(SIG_BLOCK, &sigpipe, std::ptr::null_mut()), pthread_kill(pthread_self(), SIGPIPE)), (0, 0)); }
        for _ in 0..2 { assert_eq!((crate::socket(AF_INET, SOCK_STREAM, 0), crate::errno()), (-1, EINVAL)); }
        assert_eq!((pthread_sigmask(SIG_BLOCK, std::ptr::null(), &mut mask), sigpending(&mut left)), (0, 0));
        assert_eq!((sigismember(&mask, SIGPIPE), sigismember(&left, SIGPIPE)), (pending.into(), pending.into()));
    }
}

#[test]
fn destination_route_api_before_config_does_not_select_runtime() {
    if !run_child("config::tests::destination_route_api_before_config_does_not_select_runtime", "NTCP_ROUTE_NO_CONFIG_CHILD") { return; }
    assert!(crate::set_destination_route("192.0.2.1".parse::<IpAddr>().unwrap(), None).unwrap_err().raw_os_error() == Some(libc::EINVAL) && crate::CONFIG.get().is_none() && crate::RUNTIME.get().is_none());
}

#[test]
fn routes_segment_routes_and_named_ports() {
    let cfg = ok("route.192.0.2.1.mtu=640\nroute.192.0.2.1.advertised_mss=600\nroute.192.0.2.1.initial_search_low=552\nroute.192.0.2.2.mtu=1400\n");
    assert_eq!((cfg.routes.len(), cfg.routes[0]), (2, ("192.0.2.1".parse().unwrap(), ntcp::RoutePolicy { mtu: Some(640), advertised_mss: Some(600), initial_search_low: Some(552), ..Default::default() })));
    reject(BASE, &["route.0.0.0.0.mtu=640", "route.192.0.2.1.mtu=0", "route.192.0.2.1.mtu=640\nroute.192.0.2.1.initial_search_low=700", "route.192.0.2.1.mtu=640\nroute.192.0.2.1.mtu=700", "ipv6.srh.2001:db8:d::/48=2001:db8:5::1"]);
    let (mut dup, mut cap) = (cfg.clone(), cfg);
    (dup.routes.push(dup.routes[0]), cap.tcp.max_route_policies = 1);
    assert!(dup.validate().is_err() && cap.validate().is_err());

    const BASE6: &str = "io.interface=ntcp0\nio.address=2001:db8:1::2\ntcp.mem=67108864 89478485 134217728\n";
    let (cfg6, v6) = (SocketConfig::parse(&format!("{BASE6}ipv6.srh.2001:db8:d::/48=2001:db8:5::1, 2001:db8:6::1\nroute.2001:db8:d::9.mtu=1400\n")).unwrap(), |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap());
    let max = (0..126).map(|i| format!("2001:db8:100:{i:x}::1")).collect::<Vec<_>>().join(",");
    assert_eq!((cfg6.routes.len(), cfg6.segment_routes, SocketConfig::parse(&format!("{BASE6}ipv6.srh.2001:db8:d::/48={max}\n")).unwrap().segment_routes[0].segments.len()), (1, vec![crate::SegmentRoute { destination: "2001:db8:d::/48".parse().unwrap(), segments: vec![v6("2001:db8:5::1"), v6("2001:db8:6::1")] }], 126));
    reject(BASE6, &["ipv6.srh.2001:db8:d::/48=2001:db8:5::1\nipv6.srh.2001:db8:d:0::/48=2001:db8:6::1", "ipv6.srh.fe80::/64=2001:db8:5::1", "ipv6.srh.2001:db8:d::1/48=2001:db8:5::1", "ipv6.srh.2001:db8:d::/48=fe80::1", &format!("ipv6.srh.2001:db8:d::/48={max},2001:db8:200::1")]);

    let (af, af6, io_af, io_af6) = ("io.backend=af-packet\nio.interface=eth0\nio.address=10.73.0.2\nio.next_hop_mac=02:00:00:00:00:01\ntcp.mem=67108864 89478485 134217728\n", "io.backend=af-packet\nio.interface=eth0\nio.address=2001:db8::2\nio.next_hop_mac=02:00:00:00:00:01\ntcp.mem=67108864 89478485 134217728\n", "io.backend=af-packet\nio.interface=eth0\nio.address=10.73.1.2\nio.prefix=24\ntcp.mem=67108864 89478485 134217728\n", "io.backend=af-packet\nio.interface=eth0\nio.address=fe80::1\nio.prefix=64\ntcp.mem=67108864 89478485 134217728\n");
    let res = SocketConfig::parse(&format!("{af}port.b.interface=eth1\nport.b.address=10.73.1.2\nport.b.prefix=24\nport.b.neighbor.10.73.1.1=02:00:00:00:00:0a\nport.b.gateway.10.80.0.0/16=10.73.1.1\n")).unwrap();
    let io_cfg = SocketConfig::parse(&format!("{io_af}io.neighbor.10.73.1.1=02:00:00:00:00:0a\nio.gateway.10.80.0.0/16=10.73.1.1\n")).unwrap();
    assert!(ok("port.b.interface=ntcp1\nport.b.address=10.73.1.2\nport.b.prefix=24\n").ports[0].prefix == Some(24) && io_cfg.io.resolves() && res.ports[0].gateways.len() == 1 && io_cfg.io.gateways.len() == 1 && SocketConfig::parse(&format!("{af6}ipv6.srh.2001:db8:9::/48=2001:db8:7::1\n")).is_ok() && SocketConfig::parse(&format!("{io_af6}io.gateway.2001:db8:5::/48=fe80::fe\n")).is_ok());
    reject(BASE, &["port.b.interface=ntcp0\nport.b.address=10.73.1.2", "port.b.address=10.73.1.2", "port.b!.interface=ntcp1\nport.b!.address=10.73.1.2", "port.b.interface=ntcp1\nport.b.address=10.73.0.2", "port.b.interface=ntcp1\nport.b.address=2001:db8::2"]);
    for (p, base) in [("port.b", format!("{af}port.b.interface=eth1\nport.b.address=10.73.1.2\nport.b.prefix=24\n")), ("io", io_af.into())] {
        for tmpl in ["{p}.neighbor.10.74.0.1=02:00:00:00:00:0a", "{p}.neighbor.10.73.1.2=02:00:00:00:00:0a", "{p}.neighbor.10.73.1.1=01:00:5e:00:00:01", "{p}.gateway.10.80.0.0/16=10.73.1.1", "{p}.neighbor.10.73.1.1=02:00:00:00:00:0a\n{p}.gateway.10.80.0.1/16=10.73.1.1", "{p}.next_hop_mac=02:00:00:00:00:02\n{p}.neighbor.10.73.1.1=02:00:00:00:00:0a"] { assert!(SocketConfig::parse(&format!("{base}{}\n", tmpl.replace("{p}", p))).is_err(), "{p}: {tmpl}"); }
    }
    reject(MEM, &["io.backend=af-packet\nio.interface=eth0\nio.address=10.73.0.2"]);
    reject("", &[&format!("{io_af6}io.neighbor.fe80::fe=02:00:00:00:00:0a"), &format!("{io_af6}ipv6.srh.2001:db8:9::/48=2001:db8:7::1")]);
    let mut cfg = ok("port.b.interface=ntcp1\nport.b.address=10.73.1.2\n");
    (cfg.ports.push(cfg.ports[0].clone()), assert!(cfg.validate().is_err()));
}
