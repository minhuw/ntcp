//! Versioned, length-prefixed bounded text protocol of the local path control
//! socket. Every frame is a big-endian `u32` body length followed by a UTF-8
//! body. Request: `"v1 <op> [args...]"`. Response: `"v1 <status>\n[body]"`.

use std::fmt::Write as _;
use std::net::IpAddr;

pub const VERSION: &str = "v1";
/// Big-endian body length prefix on every frame.
pub const LENGTH_PREFIX: usize = 4;
pub const MAX_REQUEST_BODY: usize = 1024;
pub const MAX_REQUEST_FRAME: usize = LENGTH_PREFIX + MAX_REQUEST_BODY;
pub const MAX_RESPONSE_BODY: usize = 64 * 1024;
pub const MAX_RESPONSE_FRAME: usize = LENGTH_PREFIX + MAX_RESPONSE_BODY;
/// IPv4 plateau table maximum length.
pub const PLATEAUS: usize = 16;

/// Response status. Every status except `Ok` means nothing changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Ok,
    Malformed,
    UnknownVersion,
    UnknownOpcode,
    Oversized,
    Unauthorized,
    Stale,
    NotFound,
    Ambiguous,
    Invalid,
    Capacity,
    Busy,
    Failed,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Malformed => "malformed",
            Self::UnknownVersion => "unknown-version",
            Self::UnknownOpcode => "unknown-opcode",
            Self::Oversized => "oversized",
            Self::Unauthorized => "unauthorized",
            Self::Stale => "stale",
            Self::NotFound => "not-found",
            Self::Ambiguous => "ambiguous",
            Self::Invalid => "invalid",
            Self::Capacity => "capacity",
            Self::Busy => "busy",
            Self::Failed => "failed",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "ok" => Self::Ok,
            "malformed" => Self::Malformed,
            "unknown-version" => Self::UnknownVersion,
            "unknown-opcode" => Self::UnknownOpcode,
            "oversized" => Self::Oversized,
            "unauthorized" => Self::Unauthorized,
            "stale" => Self::Stale,
            "not-found" => Self::NotFound,
            "ambiguous" => Self::Ambiguous,
            "invalid" => Self::Invalid,
            "capacity" => Self::Capacity,
            "busy" => Self::Busy,
            "failed" => Self::Failed,
            _ => return None,
        })
    }
}

/// Complete administrative policy of one target (compare-and-set replaces all
/// of it; the default policy clears it).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Policy {
    pub discovery_disabled: bool,
    pub estimate: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Aging {
    Infinity,
    Seconds(u64),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    QueryRoutes,
    QueryPaths,
    QueryClients {
        path: u64,
    },
    SelectRoute {
        network: IpAddr,
        length: u8,
    },
    SetRoutePolicy {
        route: u64,
        expected: u64,
        policy: Policy,
    },
    SetPathPolicy {
        path: u64,
        expected: u64,
        policy: Policy,
    },
    GetPlateaus,
    SetPlateaus(Vec<u32>),
    GetAging,
    SetAging(Aging),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub status: Status,
    pub body: String,
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(LENGTH_PREFIX + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn push_policy(buf: &mut String, policy: Policy) {
    let _ = write!(buf, " {}", u8::from(policy.discovery_disabled));
    match policy.estimate {
        Some(v) => {
            let _ = write!(buf, " {v}");
        }
        None => buf.push_str(" -"),
    }
}

pub fn encode_request(request: &Request) -> Vec<u8> {
    let mut line = String::from(VERSION);
    match request {
        Request::QueryRoutes => line.push_str(" routes"),
        Request::QueryPaths => line.push_str(" paths"),
        Request::QueryClients { path } => {
            let _ = write!(line, " clients {path:016x}");
        }
        Request::SelectRoute { network, length } => {
            let _ = write!(line, " select {network}/{length}");
        }
        Request::SetRoutePolicy {
            route,
            expected,
            policy,
        } => {
            let _ = write!(line, " set-route {route:016x} {expected}");
            push_policy(&mut line, *policy);
        }
        Request::SetPathPolicy {
            path,
            expected,
            policy,
        } => {
            let _ = write!(line, " set-path {path:016x} {expected}");
            push_policy(&mut line, *policy);
        }
        Request::GetPlateaus => line.push_str(" get-plateaus"),
        Request::SetPlateaus(values) => {
            line.push_str(" set-plateaus");
            for v in values {
                let _ = write!(line, " {v}");
            }
        }
        Request::GetAging => line.push_str(" get-aging"),
        Request::SetAging(Aging::Infinity) => line.push_str(" set-aging infinity"),
        Request::SetAging(Aging::Seconds(s)) => {
            let _ = write!(line, " set-aging {s}");
        }
    }
    frame(line.as_bytes())
}

fn parse_hex(s: &str) -> Result<u64, Status> {
    u64::from_str_radix(s, 16).map_err(|_| Status::Malformed)
}

fn parse_policy(disabled: &str, estimate: &str) -> Result<Policy, Status> {
    let discovery_disabled = match disabled {
        "0" => false,
        "1" => true,
        _ => return Err(Status::Malformed),
    };
    let estimate = match estimate {
        "-" => None,
        v => Some(v.parse::<u32>().map_err(|_| Status::Malformed)?),
    };
    Ok(Policy {
        discovery_disabled,
        estimate,
    })
}

pub fn decode_request(body: &[u8]) -> Result<Request, Status> {
    let text = std::str::from_utf8(body).map_err(|_| Status::Malformed)?;
    if text.contains('\n') || text.contains('\r') {
        return Err(Status::Malformed);
    }
    let mut parts = text.split(' ');
    let version = parts.next().ok_or(Status::Malformed)?;
    if version != VERSION {
        return Err(Status::UnknownVersion);
    }
    let op = parts.next().ok_or(Status::Malformed)?;
    let args: Vec<&str> = parts.collect();
    match (op, args.as_slice()) {
        ("routes", []) => Ok(Request::QueryRoutes),
        ("paths", []) => Ok(Request::QueryPaths),
        ("clients", [path]) => Ok(Request::QueryClients {
            path: parse_hex(path)?,
        }),
        ("select", [prefix]) => {
            let (net, len) = prefix.split_once('/').ok_or(Status::Malformed)?;
            let network = net.parse::<IpAddr>().map_err(|_| Status::Malformed)?;
            let length = len.parse::<u8>().map_err(|_| Status::Malformed)?;
            Ok(Request::SelectRoute { network, length })
        }
        ("set-route", [route, expected, disabled, estimate]) => Ok(Request::SetRoutePolicy {
            route: parse_hex(route)?,
            expected: expected.parse().map_err(|_| Status::Malformed)?,
            policy: parse_policy(disabled, estimate)?,
        }),
        ("set-path", [path, expected, disabled, estimate]) => Ok(Request::SetPathPolicy {
            path: parse_hex(path)?,
            expected: expected.parse().map_err(|_| Status::Malformed)?,
            policy: parse_policy(disabled, estimate)?,
        }),
        ("get-plateaus", []) => Ok(Request::GetPlateaus),
        ("set-plateaus", values) if !values.is_empty() && values.len() <= PLATEAUS => {
            let parsed = values
                .iter()
                .map(|v| v.parse::<u32>())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Status::Malformed)?;
            Ok(Request::SetPlateaus(parsed))
        }
        ("get-aging", []) => Ok(Request::GetAging),
        ("set-aging", ["infinity"]) => Ok(Request::SetAging(Aging::Infinity)),
        ("set-aging", [secs]) => Ok(Request::SetAging(Aging::Seconds(
            secs.parse().map_err(|_| Status::Malformed)?,
        ))),
        (
            "routes" | "paths" | "clients" | "select" | "set-route" | "set-path"
            | "get-plateaus" | "set-plateaus" | "get-aging" | "set-aging",
            _,
        ) => Err(Status::Malformed),
        _ => Err(Status::UnknownOpcode),
    }
}

pub fn encode_response(out: &mut Vec<u8>, status: Status, body: &str) {
    out.clear();
    out.extend_from_slice(&[0u8; LENGTH_PREFIX]);
    let header_ok = status == Status::Ok;
    let payload = if header_ok { body } else { "" };
    let header_len = VERSION.len() + 1 + status.name().len() + 1;
    let total = header_len + payload.len();
    if total > MAX_RESPONSE_BODY {
        let cap = format!("{VERSION} {}\n", Status::Capacity.name());
        out[..LENGTH_PREFIX].copy_from_slice(&(cap.len() as u32).to_be_bytes());
        out.extend_from_slice(cap.as_bytes());
        return;
    }
    out[..LENGTH_PREFIX].copy_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(VERSION.as_bytes());
    out.push(b' ');
    out.extend_from_slice(status.name().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(payload.as_bytes());
}

pub fn decode_response(raw: &[u8]) -> Option<Response> {
    let text = std::str::from_utf8(raw).ok()?;
    let (header, rest) = text.split_once('\n')?;
    let status_name = header.strip_prefix(VERSION)?.strip_prefix(' ')?;
    let status = Status::from_name(status_name)?;
    if status != Status::Ok && !rest.is_empty() {
        return None;
    }
    Some(Response {
        status,
        body: rest.to_string(),
    })
}
