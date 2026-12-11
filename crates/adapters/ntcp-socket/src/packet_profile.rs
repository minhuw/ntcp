// SPDX-License-Identifier: GPL-2.0-or-later
// Packetdrill setup: local fixtures and one upstream baseline with fixed deltas.
use crate::*;
use ntcp::EndpointConfig;
pub const LIMIT: usize = 128;
pub const BYTES: usize = 65535;
pub fn diagnostic(kind: &str, reason: &str) {
    let message = format!("NTCP_PACKETDRILL_{kind}: {reason}\n");
    unsafe {
        syscall(SYS_write, STDERR_FILENO, message.as_ptr(), message.len());
    }
}
pub fn unsupported(reason: &str) -> i32 {
    diagnostic("UNSUPPORTED", reason);
    ENOSYS
}
// Raw socket-key bytes; sysctl word decoding belongs to the audited runner.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CookieKey([u8; 16]);
impl std::fmt::Debug for CookieKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpstreamOptions {
    pub application_protected_tfo: bool,
    pub application_protected_tfo_client: bool,
    pub no_timestamps: bool,
    pub ecn: bool,
    pub lowat4000: bool,
    pub linux_cookie: bool,
    pub cookie_key: Option<CookieKey>,
    pub tfo_listen: bool,
    pub early_response: bool,
    pub pmtud1500: bool,
    pub link_mtu: Option<u32>,
    pub budget128m: bool,
    pub budget224m: bool,
    pub immediate_ack: bool,
    pub peer_ack_delay200ms: bool,
    pub reno: bool,
    pub paced: bool,
    pub no_gso: bool,
    pub receive64k: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Baseline,
    Pipeline,
    PipelinePaced,
    PipelineGso,
    PipelinePacedGso,
    Sack,
    Upstream(UpstreamOptions),
}
impl Profile {
    pub fn flags(self) -> String {
        match self {
            Self::Baseline => "baseline".into(),
            Self::Pipeline => "pipeline".into(),
            Self::PipelinePaced => "pipeline-paced".into(),
            Self::PipelineGso => "pipeline-gso".into(),
            Self::PipelinePacedGso => "pipeline-paced-gso".into(),
            Self::Sack => "sack".into(),
            Self::Upstream(options) => {
                let mut flags = String::from("upstream");
                if let Some(mtu) = options.link_mtu {
                    flags.push_str(&format!(",link-mtu={mtu}"));
                }
                for (enabled, token) in [
                    (options.no_timestamps, "no-timestamps"),
                    (options.ecn, "ecn"),
                    (options.lowat4000, "lowat4000"),
                    (options.linux_cookie, "linux-cookie"),
                    (options.tfo_listen, "tfo-listen"),
                    (
                        options.application_protected_tfo,
                        "application-protected-tfo",
                    ),
                    (
                        options.application_protected_tfo_client,
                        "application-protected-tfo-client",
                    ),
                    (options.early_response, "early-response"),
                    (options.pmtud1500, "pmtud1500"),
                    (options.budget128m, "budget128m"),
                    (options.budget224m, "budget224m"),
                    (options.immediate_ack, "immediate-ack"),
                    (options.peer_ack_delay200ms, "peer-ack-delay200ms"),
                    (options.reno, "reno"),
                    (options.paced, "paced"),
                    (options.no_gso, "no-gso"),
                    (options.receive64k, "receive64k"),
                ] {
                    if enabled {
                        flags.push(',');
                        flags.push_str(token);
                    }
                }
                if let Some(key) = options.cookie_key {
                    flags.push_str(",tfo-key=");
                    for byte in key.0 {
                        use std::fmt::Write;
                        write!(flags, "{byte:02x}").unwrap();
                    }
                }
                flags
            }
        }
    }
}
pub fn profile(flags: &str) -> Result<(IpAddr, Profile)> {
    let mut local = None;
    let mut selected = None;
    let mut options = UpstreamOptions::default();
    // Legacy no-op tokens still passed by packetdrill runners; accepted for CLI compatibility.
    let (mut adaptive_ack, mut prealloc3, mut prealloc4, mut abort_with_ack, mut coalesce_read_window) =
        (false, false, false, false, false);
    let mut has_options = false;
    for flag in flags.split(',') {
        if let Some(ip) = flag.strip_prefix("local=") {
            if local.is_some() {
                return Err(unsupported("duplicate local in so_flags"));
            }
            local = Some(
                ip.parse()
                    .map_err(|_| unsupported("invalid local IP in so_flags"))?,
            );
            continue;
        }
        if let Some(text) = flag.strip_prefix("link-mtu=") {
            let mtu: u32 = text.parse().map_err(|_| unsupported("invalid link MTU"))?;
            if options.link_mtu.replace(mtu).is_some()
                || text != mtu.to_string()
                || !(68..=65535).contains(&mtu)
            {
                return Err(unsupported("invalid or duplicate link MTU"));
            }
            has_options = true;
            continue;
        }
        if let Some(hex) = flag.strip_prefix("tfo-key=") {
            if options.cookie_key.is_some()
                || hex.len() != 32
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(unsupported("invalid or duplicate raw TFO key in so_flags"));
            }
            let mut bytes = [0; 16];
            for (byte, digits) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
                *byte = u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap();
            }
            options.cookie_key = Some(CookieKey(bytes));
            has_options = true;
            continue;
        }
        let selection = match flag {
            "baseline" => Some(Profile::Baseline),
            "pipeline" => Some(Profile::Pipeline),
            "pipeline-paced" => Some(Profile::PipelinePaced),
            "pipeline-gso" => Some(Profile::PipelineGso),
            "pipeline-paced-gso" => Some(Profile::PipelinePacedGso),
            "sack" => Some(Profile::Sack),
            "upstream" => Some(Profile::Upstream(UpstreamOptions::default())),
            _ => None,
        };
        if let Some(selection) = selection {
            if selected.replace(selection).is_some() {
                return Err(unsupported("duplicate or conflicting profiles in so_flags"));
            }
        } else {
            let option = match flag {
                "no-timestamps" => &mut options.no_timestamps,
                "ecn" => &mut options.ecn,
                "adaptive-ack" => &mut adaptive_ack,
                "lowat4000" => &mut options.lowat4000,
                "linux-cookie" => &mut options.linux_cookie,
                "tfo-listen" => &mut options.tfo_listen,
                "application-protected-tfo" => &mut options.application_protected_tfo,
                "application-protected-tfo-client" => &mut options.application_protected_tfo_client,
                "early-response" => &mut options.early_response,
                "pmtud1500" => &mut options.pmtud1500,
                "budget128m" => &mut options.budget128m,
                "budget224m" => &mut options.budget224m,
                "prealloc3" => &mut prealloc3,
                "prealloc4" => &mut prealloc4,
                "immediate-ack" => &mut options.immediate_ack,
                "peer-ack-delay200ms" => &mut options.peer_ack_delay200ms,
                "abort-with-ack" => &mut abort_with_ack,
                "coalesce-read-window" => &mut coalesce_read_window,
                "reno" => &mut options.reno,
                "paced" => &mut options.paced,
                "no-gso" => &mut options.no_gso,
                "receive64k" => &mut options.receive64k,
                _ => return Err(unsupported("unknown so_flags token")),
            };
            if *option {
                return Err(unsupported("duplicate option in so_flags"));
            }
            *option = true;
            has_options = true;
        }
    }
    let mut selected =
        selected.ok_or_else(|| unsupported("so_flags requires exactly one profile"))?;
    if matches!(selected, Profile::Upstream(_)) {
        if options.budget128m && options.budget224m
            || adaptive_ack && options.immediate_ack
            || prealloc3 && prealloc4
            || options.pmtud1500 && options.link_mtu.is_some()
            || options.cookie_key.is_some() && !options.linux_cookie
        {
            return Err(unsupported("conflicting upstream options"));
        }
        #[cfg(not(feature = "tfo-linux-cookie"))]
        if options.linux_cookie {
            return Err(unsupported("option requires tfo-linux-cookie feature"));
        }
        selected = Profile::Upstream(options);
    } else if has_options {
        return Err(unsupported("options require upstream baseline"));
    }
    let local = local.ok_or_else(|| unsupported("so_flags requires local=<IP>"))?;
    if !crate::ip::global_unicast(local)
        || local.is_ipv6() && options.link_mtu.is_some_and(|mtu| mtu < 1280)
    {
        return Err(unsupported("invalid local unicast IP"));
    }
    Ok((local, selected))
}
pub(crate) fn config(profile: Profile) -> EndpointConfig {
    let mut config = EndpointConfig {
        max_connections: LIMIT,
        max_listeners: LIMIT,
        max_control_packets: LIMIT,
        max_buffer_bytes: 32 * 1024 * 1024,
        ..EndpointConfig::default()
    };
    let c = &mut config.connection;
    c.receive_capacity = 65535;
    c.mss = 1460;
    c.initial_window = ntcp::InitialWindow::Rfc5681;
    c.congestion_algorithm = ntcp::CongestionAlgorithm::Reno;
    c.pacing = matches!(profile, Profile::PipelinePaced | Profile::PipelinePacedGso)
        .then(ntcp::PacingConfig::default);
    c.sack = profile == Profile::Sack;
    c.ecn = false;
    c.coalesce_read_window_updates = false;
    c.send_ip_payload_limit = 65515;
    if let Profile::Upstream(o) = profile {
        // Linux's listeners take a fresh SYN for a tuple in TIME-WAIT.
        config.reuse_time_wait = true;
        config.max_buffer_bytes = if o.budget224m {
            224
        } else if o.budget128m {
            128
        } else {
            32
        } * 1024
            * 1024;
        config.preallocate_connections = 1;
        c.receive_capacity = if o.receive64k { 65535 } else { 8 * 1024 * 1024 };
        c.initial_window = ntcp::InitialWindow::Iw10;
        c.congestion_algorithm = if o.reno {
            ntcp::CongestionAlgorithm::Reno
        } else {
            ntcp::CongestionAlgorithm::Cubic
        };
        c.pacing = o.paced.then(ntcp::PacingConfig::default);
        c.fast_open_early_response = o.early_response;
        c.cubic_hystart = true;
        c.cubic_fast_convergence = true;
        c.timestamps = !o.no_timestamps;
        c.sack = true;
        c.rack = true;
        c.tlp = true;
        c.prr = true;
        c.prr_pacing = o.paced;
        c.rto_min_us = 200_000;
        c.ecn = o.ecn;
        c.abort_with_ack = true;
        c.coalesce_read_window_updates =
            ntcp::ConnectionConfig::default().coalesce_read_window_updates;
        c.output_group_flush = true;
        if o.peer_ack_delay200ms {
            c.peer_max_ack_delay_us = 200_000;
        }
        c.adaptive_ack = !o.immediate_ack;
        c.delayed_ack_us = if o.immediate_ack { 0 } else { 200_000 };
        c.time_wait_us = 60_000_000;
        if let Some(mtu) = o.link_mtu {
            c.pmtud = Some(ntcp::PmtudConfig::new(mtu));
        } else if o.pmtud1500 {
            c.pmtud = Some(ntcp::PmtudConfig::new(1500));
        }
    }
    config
}
// Linux defaults key unless an explicit raw key was configured before startup.
pub(crate) fn cookie_policy(profile: Profile) -> ntcp::FastOpenCookiePolicy {
    #[cfg(feature = "tfo-linux-cookie")]
    if let Profile::Upstream(UpstreamOptions {
        linux_cookie: true,
        cookie_key,
        ..
    }) = profile
    {
        let key = cookie_key.map_or(
            [
                0xa1, 0xa1, 0xa1, 0xa1, 0xb2, 0xb2, 0xb2, 0xb2, 0xc3, 0xc3, 0xc3, 0xc3, 0xd4, 0xd4,
                0xd4, 0xd4,
            ],
            |key| key.0,
        );
        return ntcp::FastOpenCookiePolicy::LinuxSipHash24(ntcp::LinuxSipHash24Key::new(key));
    }
    let _ = profile;
    ntcp::FastOpenCookiePolicy::HmacSha256
}
pub(crate) fn gso(profile: Profile) -> Option<ntcp::GsoLimits> {
    if matches!(profile, Profile::PipelineGso | Profile::PipelinePacedGso)
        || matches!(profile, Profile::Upstream(o) if !o.no_gso)
    {
        Some(ntcp::GsoLimits {
            max_bytes: 65536,
            max_segments: 16,
        })
    } else {
        None
    }
}
fn parse_ip(bytes: &[u8]) -> Result<crate::ip::Packet<'_>> {
    match bytes.first().ok_or(EINVAL)? >> 4 {
        4 => {
            if bytes.len() < 20 {
                return Err(EINVAL);
            }
            if bytes[0] & 15 != 5 {
                return Err(unsupported("IPv4 options"));
            }
            if u16::from_be_bytes([bytes[6], bytes[7]]) & 0xbfff != 0 {
                return Err(unsupported("IPv4 fragmentation/reserved flag"));
            }
            let p = ntcp_ip::parse(bytes, false).map_err(|_| EINVAL)?;
            Ok(crate::ip::Packet {
                ip: p.ip,
                #[cfg(test)]
                traffic_class: p.traffic_class,
                protocol: p.protocol,
                payload: p.payload,
            })
        }
        6 => {
            let p = ntcp_ip6::parse(bytes).map_err(|_| EINVAL)?;
            if !p.base_layout() {
                return Err(EINVAL);
            }
            Ok(crate::ip::Packet {
                ip: p.ip,
                #[cfg(test)]
                traffic_class: p.traffic_class,
                protocol: p.protocol,
                payload: p.payload,
            })
        }
        _ => Err(EINVAL),
    }
}
// Injection admits only the ICMP feedback understood by production input_ip.
// Keep parse_frame TCP-only: its callers consume the payload as TCP.
pub(crate) fn validate_injection(bytes: &[u8]) -> Result<()> {
    let p = parse_ip(bytes)?;
    if p.protocol == 6 {
        ntcp::wire::parse(p.ip, p.payload).map_err(|_| EINVAL)?;
        return Ok(());
    }
    if p.protocol != if p.ip.source.is_ipv4() { 1 } else { 58 } {
        return Err(unsupported("packet: unsupported IP protocol"));
    }
    ntcp_icmp::decode_icmp(bytes).map_err(|error| match error {
        ntcp_icmp::Error::ProtocolUnsupported => {
            unsupported("packet: unsupported ICMP error type/code")
        }
        _ => EINVAL,
    })?;
    Ok(())
}
pub(crate) fn parse_frame(bytes: &[u8]) -> Result<crate::ip::Packet<'_>> {
    let p = parse_ip(bytes)?;
    if p.protocol != 6 {
        return Err(unsupported("packet: only TCP"));
    }
    ntcp::wire::parse(p.ip, p.payload).map_err(|_| EINVAL)?;
    Ok(p)
}

pub(crate) fn notsent_lowat(profile: Profile) -> u32 {
    if matches!(
        profile,
        Profile::Upstream(UpstreamOptions {
            lowat4000: true,
            ..
        })
    ) {
        4000
    } else {
        u32::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selected(options: &str) -> Profile {
        profile(&format!("upstream,local=192.0.2.1{options}")).unwrap().1
    }

    #[test]
    fn upstream_baseline_options_roundtrip_and_isolation() {
        let base = config(selected(""));
        let c = &base.connection;
        assert_eq!(c.congestion_algorithm, ntcp::CongestionAlgorithm::Cubic);
        assert_eq!(c.pacing, None);
        assert!(!c.prr_pacing);
        assert!(c.timestamps && c.sack && c.rack && c.tlp && c.adaptive_ack);
        assert!(c.coalesce_read_window_updates && c.abort_with_ack && c.output_group_flush);
        assert_eq!(c.initial_window, ntcp::InitialWindow::Iw10);
        assert_eq!(c.receive_capacity, 8 * 1024 * 1024);
        assert_eq!(c.delayed_ack_us, 200_000);
        assert_eq!(base.max_buffer_bytes, 32 * 1024 * 1024);
        assert_eq!(base.preallocate_connections, 1);

        for token in [
            "no-timestamps", "ecn", "adaptive-ack", "lowat4000", "pmtud1500",
            "budget128m", "budget224m", "prealloc3", "prealloc4", "early-response",
            "immediate-ack", "peer-ack-delay200ms", "abort-with-ack",
            "coalesce-read-window", "reno", "paced", "receive64k", "no-gso",
        ] {
            let p = selected(&format!(",{token}"));
            assert_eq!(profile(&format!("{},local=192.0.2.1", p.flags())).unwrap().1, p, "{token}");
            let mut actual = config(p);
            let c = &mut actual.connection;
            match token {
                "no-timestamps" => { assert!(!c.timestamps); c.timestamps = true; }
                "ecn" => { assert!(c.ecn); c.ecn = false; }
                "adaptive-ack" | "prealloc3" | "prealloc4" | "abort-with-ack" | "coalesce-read-window" => {}
                "lowat4000" => assert_eq!(notsent_lowat(p), 4000),
                "pmtud1500" => assert_eq!(
                    format!("{:?}", c.pmtud.take().unwrap()),
                    format!("{:?}", ntcp::PmtudConfig::new(1500))
                ),
                "budget128m" | "budget224m" => {
                    assert_eq!(actual.max_buffer_bytes, if token == "budget128m" { 128 } else { 224 } * 1024 * 1024);
                    actual.max_buffer_bytes = base.max_buffer_bytes;
                }
                "early-response" => { assert!(c.fast_open_early_response); c.fast_open_early_response = false; }
                "immediate-ack" => {
                    assert_eq!(c.delayed_ack_us, 0);
                    assert!(!c.adaptive_ack);
                    c.delayed_ack_us = base.connection.delayed_ack_us;
                    c.adaptive_ack = base.connection.adaptive_ack;
                }
                "peer-ack-delay200ms" => {
                    assert_eq!(c.peer_max_ack_delay_us, 200_000);
                    c.peer_max_ack_delay_us = base.connection.peer_max_ack_delay_us;
                }
                "reno" => {
                    assert_eq!(c.congestion_algorithm, ntcp::CongestionAlgorithm::Reno);
                    c.congestion_algorithm = ntcp::CongestionAlgorithm::Cubic;
                }
                "paced" => {
                    assert_eq!(c.pacing, Some(ntcp::PacingConfig::default()));
                    assert!(c.prr_pacing);
                    c.pacing = None;
                    c.prr_pacing = false;
                }
                "receive64k" => {
                    assert_eq!(c.receive_capacity, 65535);
                    c.receive_capacity = base.connection.receive_capacity;
                }
                "no-gso" => assert_eq!(gso(p), None),
                _ => unreachable!(),
            }
            assert_eq!(format!("{actual:?}"), format!("{base:?}"), "{token}");
            assert!(matches!(cookie_policy(p), ntcp::FastOpenCookiePolicy::HmacSha256));
            assert_eq!(gso(p).is_some(), token != "no-gso");
        }
    }

    #[test]
    fn native_fixture_profiles_and_link_mtu_bounds() {
        for p in [
            Profile::Baseline, Profile::Sack, Profile::Pipeline,
            Profile::PipelinePaced, Profile::PipelineGso, Profile::PipelinePacedGso,
        ] {
            let c = config(p);
            assert_eq!(c.connection.receive_capacity, 65535);
            assert_eq!(c.connection.mss, 1460);
            assert_eq!(c.connection.pacing.is_some(), matches!(p, Profile::PipelinePaced | Profile::PipelinePacedGso));
            assert_eq!(c.connection.sack, p == Profile::Sack);
            assert_eq!(notsent_lowat(p), u32::MAX);
        }
        for (local, mtu) in [("192.0.2.1", 9000), ("2001:db8::1", 1520)] {
            let (addr, p) = profile(&format!("upstream,local={local},link-mtu={mtu}")).unwrap();
            assert_eq!(config(p).connection.pmtud.unwrap().first_hop_mtu, mtu);
            assert_eq!(profile(&format!("{},local={addr}", p.flags())).unwrap().1, p);
        }
    }

    #[test]
    fn parser_fails_closed_and_redacts_tfo_key() {
        let key = "00112233445566778899aabbccddeeff";
        let base = "upstream,local=192.0.2.1";
        let keyed = format!("{base},linux-cookie,tfo-key={key}");
        let res = profile(&keyed);
        assert_eq!(res.is_ok(), cfg!(feature = "tfo-linux-cookie"));
        if let Ok((_, p)) = res {
            let dbg = format!("{p:?}");
            assert!(!dbg.contains(key) && dbg.contains("[REDACTED]"));
            assert_eq!(profile(&format!("{},local=192.0.2.1", p.flags())).unwrap().1, p);
            #[cfg(feature = "tfo-linux-cookie")]
            assert!(matches!(cookie_policy(p), ntcp::FastOpenCookiePolicy::LinuxSipHash24(_)));
        }
        for bad in [
            "upstream,local=192.0.2.1,legacy-prr",
            "upstream,local=192.0.2.1,push2",
            "upstream-basic,local=192.0.2.1",
            "upstream,unpaced,local=192.0.2.1",
            "upstream,paced,paced,local=192.0.2.1",
            "upstream,baseline,local=192.0.2.1",
            "upstream,ecn,ecn,local=192.0.2.1",
            "upstream,immediate-ack,adaptive-ack,local=192.0.2.1",
            "upstream,budget128m,budget224m,local=192.0.2.1",
            "upstream,local=192.0.2.1,prealloc3,prealloc4",
            "baseline,ecn,local=192.0.2.1",
            "ecn,local=192.0.2.1",
            "upstream,local=192.0.2.1,",
            "upstream,local=2001:db8::1,link-mtu=660",
            "upstream,local=192.0.2.1,link-mtu=67",
            "upstream,local=192.0.2.1,link-mtu=65536",
            "upstream,local=192.0.2.1,link-mtu=01520",
            "upstream,local=192.0.2.1,link-mtu=1520,pmtud1500",
            &format!("{base},tfo-key={key}"),
            &format!("{keyed},tfo-key={key}"),
            &keyed.replace(key, "00112233445566778899AABBCCDDEEFF"),
            &keyed.replace(key, "00112233445566778899aabbccddeef"),
        ] {
            assert!(profile(bad).is_err(), "{bad}");
        }
    }
}
