//! Versioned, length-prefixed bounded text protocol of the local path control
//! socket: big-endian `u32` body length + UTF-8 `"v1 <op> [args...]"` request
//! or `"v1 <status>\n[body]"` response.

use std::fmt::Write as _;
use std::net::IpAddr;

pub const VERSION: &str = "v1";
pub const LENGTH_PREFIX: usize = 4;
pub const MAX_REQUEST_BODY: usize = 1024;
pub const MAX_REQUEST_FRAME: usize = LENGTH_PREFIX + MAX_REQUEST_BODY;
pub const MAX_RESPONSE_BODY: usize = 64 * 1024;
pub const MAX_RESPONSE_FRAME: usize = LENGTH_PREFIX + MAX_RESPONSE_BODY;
pub const PLATEAUS: usize = 16;

macro_rules! statuses {
    ($($variant:ident => $name:literal),* $(,)?) => {
        /// Response status. Every status except `Ok` means nothing changed.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Status { $($variant),* }
        impl Status {
            pub fn name(self) -> &'static str { match self { $(Self::$variant => $name),* } }
            pub fn from_name(name: &str) -> Option<Self> { match name { $($name => Some(Self::$variant),)* _ => None } }
        }
    };
}

statuses! {
    Ok => "ok", Malformed => "malformed", UnknownVersion => "unknown-version",
    UnknownOpcode => "unknown-opcode", Oversized => "oversized", Unauthorized => "unauthorized",
    Stale => "stale", NotFound => "not-found", Ambiguous => "ambiguous", Invalid => "invalid",
    Capacity => "capacity", Busy => "busy", Failed => "failed",
}

/// Complete administrative policy of one target (CAS replaces all of it).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Policy { pub discovery_disabled: bool, pub estimate: Option<u32> }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Aging { Infinity, Seconds(u64) }

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    QueryRoutes,
    QueryPaths,
    QueryClients { path: u64 },
    SelectRoute { network: IpAddr, length: u8 },
    SetRoutePolicy { route: u64, expected: u64, policy: Policy },
    SetPathPolicy { path: u64, expected: u64, policy: Policy },
    GetPlateaus,
    SetPlateaus(Vec<u32>),
    GetAging,
    SetAging(Aging),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response { pub status: Status, pub body: String }

pub fn encode_request(request: &Request) -> Vec<u8> {
    let mut line = String::from(VERSION);
    let mut push_set = |op, id, expected, p: Policy| {
        let _ = write!(line, " {op} {id:016x} {expected} {}", u8::from(p.discovery_disabled));
        match p.estimate { Some(v) => { let _ = write!(line, " {v}"); } None => line.push_str(" -") }
    };
    match request {
        Request::QueryRoutes => line.push_str(" routes"),
        Request::QueryPaths => line.push_str(" paths"),
        Request::QueryClients { path } => { let _ = write!(line, " clients {path:016x}"); }
        Request::SelectRoute { network, length } => { let _ = write!(line, " select {network}/{length}"); }
        Request::SetRoutePolicy { route, expected, policy } => push_set("set-route", *route, *expected, *policy),
        Request::SetPathPolicy { path, expected, policy } => push_set("set-path", *path, *expected, *policy),
        Request::GetPlateaus => line.push_str(" get-plateaus"),
        Request::SetPlateaus(vals) => {
            line.push_str(" set-plateaus");
            for v in vals { let _ = write!(line, " {v}"); }
        }
        Request::GetAging => line.push_str(" get-aging"),
        Request::SetAging(Aging::Infinity) => line.push_str(" set-aging infinity"),
        Request::SetAging(Aging::Seconds(s)) => { let _ = write!(line, " set-aging {s}"); }
    }
    let body = line.as_bytes();
    let mut out = Vec::with_capacity(LENGTH_PREFIX + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn parse_hex(s: &str) -> Result<u64, Status> { u64::from_str_radix(s, 16).map_err(|_| Status::Malformed) }
fn parse<T: std::str::FromStr>(s: &str) -> Result<T, Status> { s.parse().map_err(|_| Status::Malformed) }

fn parse_policy(disabled: &str, estimate: &str) -> Result<Policy, Status> {
    let discovery_disabled = match disabled { "0" => false, "1" => true, _ => return Err(Status::Malformed) };
    let estimate = match estimate { "-" => None, v => Some(parse(v)?) };
    Ok(Policy { discovery_disabled, estimate })
}

pub fn decode_request(body: &[u8]) -> Result<Request, Status> {
    let text = std::str::from_utf8(body).map_err(|_| Status::Malformed)?;
    if text.contains(['\n', '\r']) { return Err(Status::Malformed); }
    let mut parts = text.split(' ');
    if parts.next().ok_or(Status::Malformed)? != VERSION { return Err(Status::UnknownVersion); }
    let op = parts.next().ok_or(Status::Malformed)?;
    let args: Vec<&str> = parts.collect();
    match (op, args.as_slice()) {
        ("routes", []) => Ok(Request::QueryRoutes),
        ("paths", []) => Ok(Request::QueryPaths),
        ("clients", [p]) => Ok(Request::QueryClients { path: parse_hex(p)? }),
        ("select", [prefix]) => {
            let (net, len) = prefix.split_once('/').ok_or(Status::Malformed)?;
            Ok(Request::SelectRoute { network: parse(net)?, length: parse(len)? })
        }
        ("set-route" | "set-path", [id, exp, dis, est]) => {
            let (id, expected, policy) = (parse_hex(id)?, parse(exp)?, parse_policy(dis, est)?);
            Ok(if op == "set-route" { Request::SetRoutePolicy { route: id, expected, policy } }
               else { Request::SetPathPolicy { path: id, expected, policy } })
        }
        ("get-plateaus", []) => Ok(Request::GetPlateaus),
        ("set-plateaus", vals) if !vals.is_empty() && vals.len() <= PLATEAUS => {
            Ok(Request::SetPlateaus(vals.iter().map(|v| parse(v)).collect::<Result<_, _>>()?))
        }
        ("get-aging", []) => Ok(Request::GetAging),
        ("set-aging", ["infinity"]) => Ok(Request::SetAging(Aging::Infinity)),
        ("set-aging", [s]) => Ok(Request::SetAging(Aging::Seconds(parse(s)?))),
        ("routes" | "paths" | "clients" | "select" | "set-route" | "set-path"
            | "get-plateaus" | "set-plateaus" | "get-aging" | "set-aging", _) => Err(Status::Malformed),
        _ => Err(Status::UnknownOpcode),
    }
}

pub fn encode_response(out: &mut Vec<u8>, status: Status, body: &str) {
    out.clear();
    out.extend_from_slice(&[0u8; LENGTH_PREFIX]);
    let (status, payload) = match (status == Status::Ok, VERSION.len() + 2 + status.name().len() + body.len()) {
        (true, n) if n <= MAX_RESPONSE_BODY => (Status::Ok, body),
        (true, _) => (Status::Capacity, ""),
        (false, _) => (status, ""),
    };
    let total = VERSION.len() + 2 + status.name().len() + payload.len();
    out[..LENGTH_PREFIX].copy_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(VERSION.as_bytes());
    out.push(b' ');
    out.extend_from_slice(status.name().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(payload.as_bytes());
}

pub fn decode_response(raw: &[u8]) -> Option<Response> {
    let (header, rest) = std::str::from_utf8(raw).ok()?.split_once('\n')?;
    let status = Status::from_name(header.strip_prefix(VERSION)?.strip_prefix(' ')?)?;
    (status == Status::Ok || rest.is_empty()).then(|| Response { status, body: rest.to_string() })
}
