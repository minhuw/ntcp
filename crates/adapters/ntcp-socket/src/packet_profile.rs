// SPDX-License-Identifier: GPL-2.0-or-later
use crate::*;
use ntcp::EndpointConfig;

pub const LIMIT: usize = 128;
pub const BYTES: usize = 65535;

pub fn diagnostic(kind: &str, reason: &str) {
    let msg = format!("NTCP_PACKETDRILL_{kind}: {reason}\n");
    unsafe { syscall(SYS_write, STDERR_FILENO, msg.as_ptr(), msg.len()); }
}

pub fn unsupported(reason: &str) -> i32 {
    diagnostic("UNSUPPORTED", reason);
    ENOSYS
}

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
    pub prealloc3: bool,
    pub prealloc4: bool,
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
            Self::Upstream(o) => {
                let mut flags = String::from("upstream");
                if let Some(mtu) = o.link_mtu { flags.push_str(&format!(",link-mtu={mtu}")); }
                for (on, tok) in [
                    (o.no_timestamps, "no-timestamps"), (o.ecn, "ecn"), (o.lowat4000, "lowat4000"),
                    (o.linux_cookie, "linux-cookie"), (o.tfo_listen, "tfo-listen"),
                    (o.application_protected_tfo, "application-protected-tfo"),
                    (o.application_protected_tfo_client, "application-protected-tfo-client"),
                    (o.early_response, "early-response"), (o.pmtud1500, "pmtud1500"),
                    (o.budget128m, "budget128m"), (o.budget224m, "budget224m"),
                    (o.prealloc3, "prealloc3"), (o.prealloc4, "prealloc4"),
                    (o.immediate_ack, "immediate-ack"), (o.peer_ack_delay200ms, "peer-ack-delay200ms"),
                    (o.reno, "reno"), (o.paced, "paced"), (o.no_gso, "no-gso"), (o.receive64k, "receive64k"),
                ] {
                    if on { flags.push(','); flags.push_str(tok); }
                }
                if let Some(key) = o.cookie_key {
                    flags.push_str(",tfo-key=");
                    for b in key.0 { use std::fmt::Write; write!(flags, "{b:02x}").unwrap(); }
                }
                flags
            }
        }
    }
}

pub fn profile(flags: &str) -> Result<(IpAddr, Profile)> {
    let (mut local, mut selected, mut o, mut has_opts) = (None, None, UpstreamOptions::default(), false);
    let (mut adaptive_ack, mut abort_with_ack, mut coalesce_rw) = (false, false, false);
    for flag in flags.split(',') {
        if let Some(ip) = flag.strip_prefix("local=") {
            if local.is_some() { return Err(unsupported("duplicate local in so_flags")); }
            local = Some(ip.parse().map_err(|_| unsupported("invalid local IP in so_flags"))?);
        } else if let Some(text) = flag.strip_prefix("link-mtu=") {
            let mtu: u32 = text.parse().map_err(|_| unsupported("invalid link MTU"))?;
            if o.link_mtu.replace(mtu).is_some() || text != mtu.to_string() || !(68..=65535).contains(&mtu) {
                return Err(unsupported("invalid or duplicate link MTU"));
            }
            has_opts = true;
        } else if let Some(hex) = flag.strip_prefix("tfo-key=") {
            if o.cookie_key.is_some() || hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err(unsupported("invalid or duplicate raw TFO key in so_flags"));
            }
            let mut bytes = [0; 16];
            for (b, d) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
                *b = u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap();
            }
            o.cookie_key = Some(CookieKey(bytes));
            has_opts = true;
        } else if let Some(sel) = match flag {
            "baseline" => Some(Profile::Baseline),
            "pipeline" => Some(Profile::Pipeline),
            "pipeline-paced" => Some(Profile::PipelinePaced),
            "pipeline-gso" => Some(Profile::PipelineGso),
            "pipeline-paced-gso" => Some(Profile::PipelinePacedGso),
            "sack" => Some(Profile::Sack),
            "upstream" => Some(Profile::Upstream(UpstreamOptions::default())),
            _ => None,
        } {
            if selected.replace(sel).is_some() { return Err(unsupported("duplicate or conflicting profiles in so_flags")); }
        } else {
            let opt = match flag {
                "no-timestamps" => &mut o.no_timestamps, "ecn" => &mut o.ecn,
                "adaptive-ack" => &mut adaptive_ack, "lowat4000" => &mut o.lowat4000,
                "linux-cookie" => &mut o.linux_cookie, "tfo-listen" => &mut o.tfo_listen,
                "application-protected-tfo" => &mut o.application_protected_tfo,
                "application-protected-tfo-client" => &mut o.application_protected_tfo_client,
                "early-response" => &mut o.early_response, "pmtud1500" => &mut o.pmtud1500,
                "budget128m" => &mut o.budget128m, "budget224m" => &mut o.budget224m,
                "prealloc3" => &mut o.prealloc3, "prealloc4" => &mut o.prealloc4,
                "immediate-ack" => &mut o.immediate_ack, "peer-ack-delay200ms" => &mut o.peer_ack_delay200ms,
                "abort-with-ack" => &mut abort_with_ack, "coalesce-read-window" => &mut coalesce_rw,
                "reno" => &mut o.reno, "paced" => &mut o.paced, "no-gso" => &mut o.no_gso, "receive64k" => &mut o.receive64k,
                _ => return Err(unsupported("unknown so_flags token")),
            };
            if *opt { return Err(unsupported("duplicate option in so_flags")); }
            *opt = true;
            has_opts = true;
        }
    }
    let mut sel = selected.ok_or_else(|| unsupported("so_flags requires exactly one profile"))?;
    if matches!(sel, Profile::Upstream(_)) {
        if (o.budget128m && o.budget224m) || (adaptive_ack && o.immediate_ack)
            || (o.prealloc3 && o.prealloc4) || (o.pmtud1500 && o.link_mtu.is_some())
            || (o.cookie_key.is_some() && !o.linux_cookie)
        {
            return Err(unsupported("conflicting upstream options"));
        }
        #[cfg(not(feature = "tfo-linux-cookie"))]
        if o.linux_cookie { return Err(unsupported("option requires tfo-linux-cookie feature")); }
        sel = Profile::Upstream(o);
    } else if has_opts {
        return Err(unsupported("options require upstream baseline"));
    }
    let local = local.ok_or_else(|| unsupported("so_flags requires local=<IP>"))?;
    if !crate::ip::global_unicast(local) || (local.is_ipv6() && o.link_mtu.is_some_and(|m| m < 1280)) {
        return Err(unsupported("invalid local unicast IP"));
    }
    Ok((local, sel))
}

pub(crate) fn config(profile: Profile) -> EndpointConfig {
    let mut cfg = EndpointConfig {
        max_connections: LIMIT, max_listeners: LIMIT, max_control_packets: LIMIT,
        max_buffer_bytes: 32 * 1024 * 1024, ..EndpointConfig::default()
    };
    let c = &mut cfg.connection;
    (c.receive_capacity, c.mss, c.initial_window, c.congestion_algorithm) = (65535, 1460, ntcp::InitialWindow::Rfc5681, ntcp::CongestionAlgorithm::Reno);
    c.pacing = matches!(profile, Profile::PipelinePaced | Profile::PipelinePacedGso).then(ntcp::PacingConfig::default);
    (c.sack, c.ecn, c.coalesce_read_window_updates, c.send_ip_payload_limit) = (profile == Profile::Sack, false, false, 65515);
    if let Profile::Upstream(o) = profile {
        cfg.reuse_time_wait = true;
        cfg.max_buffer_bytes = if o.budget224m { 224 } else if o.budget128m { 128 } else { 32 } * 1024 * 1024;
        cfg.preallocate_connections = if o.prealloc4 { 4 } else if o.prealloc3 { 3 } else { 1 };
        c.receive_capacity = if o.receive64k { 65535 } else { 8 * 1024 * 1024 };
        c.initial_window = ntcp::InitialWindow::Iw10;
        c.congestion_algorithm = if o.reno { ntcp::CongestionAlgorithm::Reno } else { ntcp::CongestionAlgorithm::Cubic };
        c.pacing = o.paced.then(ntcp::PacingConfig::default);
        (c.fast_open_early_response, c.cubic_hystart, c.cubic_fast_convergence, c.timestamps) = (o.early_response, true, true, !o.no_timestamps);
        (c.sack, c.rack, c.tlp, c.prr, c.prr_pacing, c.rto_min_us, c.ecn) = (true, true, true, true, o.paced, 200_000, o.ecn);
        (c.abort_with_ack, c.output_group_flush) = (true, true);
        c.coalesce_read_window_updates = ntcp::ConnectionConfig::default().coalesce_read_window_updates;
        if o.peer_ack_delay200ms { c.peer_max_ack_delay_us = 200_000; }
        (c.adaptive_ack, c.delayed_ack_us, c.time_wait_us) = (!o.immediate_ack, if o.immediate_ack { 0 } else { 200_000 }, 60_000_000);
        c.pmtud = o.link_mtu.or(o.pmtud1500.then_some(1500)).map(ntcp::PmtudConfig::new);
    }
    cfg
}

pub(crate) fn cookie_policy(profile: Profile) -> ntcp::FastOpenCookiePolicy {
    #[cfg(feature = "tfo-linux-cookie")]
    if let Profile::Upstream(UpstreamOptions { linux_cookie: true, cookie_key, .. }) = profile {
        let key = cookie_key.map_or([0xa1, 0xa1, 0xa1, 0xa1, 0xb2, 0xb2, 0xb2, 0xb2, 0xc3, 0xc3, 0xc3, 0xc3, 0xd4, 0xd4, 0xd4, 0xd4], |k| k.0);
        return ntcp::FastOpenCookiePolicy::LinuxSipHash24(ntcp::LinuxSipHash24Key::new(key));
    }
    let _ = profile;
    ntcp::FastOpenCookiePolicy::HmacSha256
}

pub(crate) fn gso(profile: Profile) -> Option<ntcp::GsoLimits> {
    (matches!(profile, Profile::PipelineGso | Profile::PipelinePacedGso) || matches!(profile, Profile::Upstream(o) if !o.no_gso))
        .then_some(ntcp::GsoLimits { max_bytes: 65536, max_segments: 16 })
}

fn parse_ip(bytes: &[u8]) -> Result<crate::ip::Packet<'_>> {
    match bytes.first().ok_or(EINVAL)? >> 4 {
        4 => {
            if bytes.len() < 20 { return Err(EINVAL); }
            if bytes[0] & 15 != 5 { return Err(unsupported("IPv4 options")); }
            if u16::from_be_bytes([bytes[6], bytes[7]]) & 0xbfff != 0 { return Err(unsupported("IPv4 fragmentation/reserved flag")); }
            let p = ntcp_ip::parse(bytes, false).map_err(|_| EINVAL)?;
            Ok(crate::ip::Packet { ip: p.ip, #[cfg(test)] traffic_class: p.traffic_class, protocol: p.protocol, payload: p.payload })
        }
        6 => {
            let p = ntcp_ip6::parse(bytes).map_err(|_| EINVAL)?;
            if !p.base_layout() { return Err(EINVAL); }
            Ok(crate::ip::Packet { ip: p.ip, #[cfg(test)] traffic_class: p.traffic_class, protocol: p.protocol, payload: p.payload })
        }
        _ => Err(EINVAL),
    }
}

pub(crate) fn validate_injection(bytes: &[u8]) -> Result<()> {
    let p = parse_ip(bytes)?;
    if p.protocol == 6 {
        ntcp::wire::parse(p.ip, p.payload).map_err(|_| EINVAL)?;
        return Ok(());
    }
    if p.protocol != if p.ip.source.is_ipv4() { 1 } else { 58 } {
        return Err(unsupported("packet: unsupported IP protocol"));
    }
    ntcp_icmp::decode_icmp(bytes).map_err(|e| match e {
        ntcp_icmp::Error::ProtocolUnsupported => unsupported("packet: unsupported ICMP error type/code"),
        _ => EINVAL,
    })?;
    Ok(())
}

pub(crate) fn parse_frame(bytes: &[u8]) -> Result<crate::ip::Packet<'_>> {
    let p = parse_ip(bytes)?;
    if p.protocol != 6 { return Err(unsupported("packet: only TCP")); }
    ntcp::wire::parse(p.ip, p.payload).map_err(|_| EINVAL)?;
    Ok(p)
}

pub(crate) fn notsent_lowat(profile: Profile) -> u32 {
    if matches!(profile, Profile::Upstream(UpstreamOptions { lowat4000: true, .. })) { 4000 } else { u32::MAX }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_options_roundtrip_and_rejects() {
        let sel = |opts: &str| profile(&format!("upstream,local=192.0.2.1{opts}")).unwrap().1;
        let base = config(sel(""));
        let c = &base.connection;
        assert!(c.congestion_algorithm == ntcp::CongestionAlgorithm::Cubic && c.pacing.is_none() && !c.prr_pacing
            && c.timestamps && c.sack && c.rack && c.tlp && c.adaptive_ack && c.coalesce_read_window_updates
            && c.abort_with_ack && c.output_group_flush && c.initial_window == ntcp::InitialWindow::Iw10
            && c.receive_capacity == 8 * 1024 * 1024 && c.delayed_ack_us == 200_000
            && base.max_buffer_bytes == 32 * 1024 * 1024 && base.preallocate_connections == 1);
        let default_profile = sel("");
        for tok in [
            "no-timestamps", "ecn", "adaptive-ack", "lowat4000", "pmtud1500", "budget128m", "budget224m",
            "prealloc3", "prealloc4", "early-response", "immediate-ack", "peer-ack-delay200ms",
            "abort-with-ack", "coalesce-read-window", "reno", "paced", "receive64k", "no-gso",
        ] {
            let p = sel(&format!(",{tok}"));
            let flags = p.flags();
            assert_eq!(profile(&format!("{flags},local=192.0.2.1")).unwrap().1, p, "{tok}");
            let legacy_noop = matches!(tok, "adaptive-ack" | "abort-with-ack" | "coalesce-read-window");
            assert_eq!(p != default_profile, !legacy_noop, "{tok}");
            assert_eq!(flags.split(',').any(|f| f == tok), !legacy_noop, "{tok}: {flags}");
            let mut a = config(p);
            let c = &mut a.connection;
            match tok {
                "no-timestamps" => { assert!(!c.timestamps); c.timestamps = true; }
                "ecn" => { assert!(c.ecn); c.ecn = false; }
                "lowat4000" => assert_eq!(notsent_lowat(p), 4000),
                "pmtud1500" => assert_eq!(format!("{:?}", c.pmtud.take().unwrap()), format!("{:?}", ntcp::PmtudConfig::new(1500))),
                "budget128m" | "budget224m" => { assert_eq!(a.max_buffer_bytes, if tok == "budget128m" { 128 } else { 224 } << 20); a.max_buffer_bytes = base.max_buffer_bytes; }
                "prealloc3" | "prealloc4" => { assert_eq!(a.preallocate_connections, if tok == "prealloc3" { 3 } else { 4 }); a.preallocate_connections = base.preallocate_connections; }
                "early-response" => { assert!(c.fast_open_early_response); c.fast_open_early_response = false; }
                "immediate-ack" => { assert!(!c.adaptive_ack && c.delayed_ack_us == 0); c.delayed_ack_us = 200_000; c.adaptive_ack = true; }
                "peer-ack-delay200ms" => { assert_eq!(c.peer_max_ack_delay_us, 200_000); c.peer_max_ack_delay_us = base.connection.peer_max_ack_delay_us; }
                "reno" => { assert_eq!(c.congestion_algorithm, ntcp::CongestionAlgorithm::Reno); c.congestion_algorithm = ntcp::CongestionAlgorithm::Cubic; }
                "paced" => { assert!(c.pacing == Some(ntcp::PacingConfig::default()) && c.prr_pacing); c.pacing = None; c.prr_pacing = false; }
                "receive64k" => { assert_eq!(c.receive_capacity, 65535); c.receive_capacity = base.connection.receive_capacity; }
                "no-gso" => assert_eq!(gso(p), None),
                "adaptive-ack" | "abort-with-ack" | "coalesce-read-window" => {}
                other => unreachable!("untested token {other}"),
            }
            assert_eq!(format!("{a:?}"), format!("{base:?}"), "{tok}");
            assert_eq!(gso(p).is_some(), tok != "no-gso");
        }
        for p in [Profile::Baseline, Profile::Sack, Profile::Pipeline, Profile::PipelinePaced, Profile::PipelineGso, Profile::PipelinePacedGso] {
            let c = config(p);
            assert!(c.connection.receive_capacity == 65535 && c.connection.mss == 1460
                && c.connection.pacing.is_some() == matches!(p, Profile::PipelinePaced | Profile::PipelinePacedGso)
                && c.connection.sack == (p == Profile::Sack) && notsent_lowat(p) == u32::MAX);
        }
        for (local, mtu) in [("192.0.2.1", 9000), ("2001:db8::1", 1520)] {
            let (addr, p) = profile(&format!("upstream,local={local},link-mtu={mtu}")).unwrap();
            assert_eq!((config(p).connection.pmtud.unwrap().first_hop_mtu, profile(&format!("{},local={addr}", p.flags())).unwrap().1), (mtu, p));
        }
        let key = "00112233445566778899aabbccddeeff";
        let keyed = format!("upstream,local=192.0.2.1,linux-cookie,tfo-key={key}");
        let res = profile(&keyed);
        assert_eq!(res.is_ok(), cfg!(feature = "tfo-linux-cookie"));
        if let Ok((_, p)) = res {
            let dbg = format!("{p:?}");
            assert!(!dbg.contains(key) && dbg.contains("[REDACTED]") && profile(&format!("{},local=192.0.2.1", p.flags())).unwrap().1 == p);
        }
        for bad in [
            "upstream,local=192.0.2.1,legacy-prr", "upstream,paced,paced,local=192.0.2.1",
            "upstream,baseline,local=192.0.2.1", "upstream,immediate-ack,adaptive-ack,local=192.0.2.1",
            "upstream,budget128m,budget224m,local=192.0.2.1", "upstream,local=192.0.2.1,prealloc3,prealloc4",
            "baseline,ecn,local=192.0.2.1", "ecn,local=192.0.2.1", "upstream,local=192.0.2.1,",
            "upstream,local=2001:db8::1,link-mtu=660", "upstream,local=192.0.2.1,link-mtu=67",
            "upstream,local=192.0.2.1,link-mtu=65536", "upstream,local=192.0.2.1,link-mtu=01520",
            "upstream,local=192.0.2.1,link-mtu=1520,pmtud1500", &format!("upstream,local=192.0.2.1,tfo-key={key}"),
            &format!("{keyed},tfo-key={key}"), &keyed.replace(key, "00112233445566778899AABBCCDDEEFF"),
            &keyed.replace(key, "00112233445566778899aabbccddeef"),
        ] {
            assert!(profile(bad).is_err(), "{bad}");
        }
    }
}
