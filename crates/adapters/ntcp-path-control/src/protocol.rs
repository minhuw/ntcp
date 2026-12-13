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
pub const OK_HEADER_LEN: usize = VERSION.len() + 2 + Status::Ok.name().len();
pub const MAX_OK_BODY: usize = MAX_RESPONSE_BODY - OK_HEADER_LEN;
pub const PLATEAUS: usize = 16;

macro_rules! statuses {
    ($($variant:ident => $name:literal),* $(,)?) => {
        /// Response status. Every status except `Ok` means nothing changed.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Status { $($variant),* }
        impl Status {
            pub const fn name(self) -> &'static str { match self { $(Self::$variant => $name),* } }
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
    QueryRoutesPage { cursor: usize },
    QueryRoute { route: u64 },
    QueryPaths,
    QueryPathsPage { cursor: usize },
    QueryPath { path: u64 },
    QueryClients { path: u64 },
    QueryClientsPage { path: u64, cursor: usize },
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

pub fn encode_request(request: &Request) -> Result<Vec<u8>, Status> {
    let mut line = String::from(VERSION);
    let mut push_set = |op, id, expected, p: Policy| {
        let _ = write!(line, " {op} {id:016x} {expected} {}", u8::from(p.discovery_disabled));
        match p.estimate { Some(v) => { let _ = write!(line, " {v}"); } None => line.push_str(" -") }
    };
    match request {
        Request::QueryRoutes => line.push_str(" routes"),
        Request::QueryRoutesPage { cursor } => { let _ = write!(line, " routes {cursor}"); }
        Request::QueryRoute { route } => { let _ = write!(line, " route {route:016x}"); }
        Request::QueryPaths => line.push_str(" paths"),
        Request::QueryPathsPage { cursor } => { let _ = write!(line, " paths {cursor}"); }
        Request::QueryPath { path } => { let _ = write!(line, " path {path:016x}"); }
        Request::QueryClients { path } => { let _ = write!(line, " clients {path:016x}"); }
        Request::QueryClientsPage { path, cursor } => { let _ = write!(line, " clients {path:016x} {cursor}"); }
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
    if body.len() > MAX_REQUEST_BODY {
        return Err(Status::Oversized);
    }
    let mut out = Vec::with_capacity(LENGTH_PREFIX + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn parse_hex(s: &str) -> Result<u64, Status> { u64::from_str_radix(s, 16).map_err(|_| Status::Malformed) }
fn parse<T: std::str::FromStr>(s: &str) -> Result<T, Status> { s.parse().map_err(|_| Status::Malformed) }

fn parse_policy(disabled: &str, estimate: &str) -> Result<Policy, Status> {
    let discovery_disabled = match disabled { "0" => false, "1" => true, _ => return Err(Status::Malformed) };
    let estimate = match estimate { "-" => None, v => Some(parse(v)?) };
    Ok(Policy { discovery_disabled, estimate })
}

pub fn decode_request(body: &[u8]) -> Result<Request, Status> {
    if body.len() > MAX_REQUEST_BODY { return Err(Status::Oversized); }
    let text = std::str::from_utf8(body).map_err(|_| Status::Malformed)?;
    if text.is_empty() || text.starts_with(' ') || text.contains(['\n', '\r']) {
        return Err(Status::Malformed);
    }
    let mut parts = text.split(' ');
    let version = parts.next().ok_or(Status::Malformed)?;
    if version != VERSION { return Err(Status::UnknownVersion); }
    let op = parts.next().ok_or(Status::Malformed)?;
    if op.is_empty() { return Err(Status::Malformed); }
    let args: Vec<&str> = parts.collect();
    match (op, args.as_slice()) {
        ("routes", []) => Ok(Request::QueryRoutes),
        ("routes", [c]) => Ok(Request::QueryRoutesPage { cursor: parse(c)? }),
        ("route", [r]) => Ok(Request::QueryRoute { route: parse_hex(r)? }),
        ("paths", []) => Ok(Request::QueryPaths),
        ("paths", [c]) => Ok(Request::QueryPathsPage { cursor: parse(c)? }),
        ("path", [p]) => Ok(Request::QueryPath { path: parse_hex(p)? }),
        ("clients", [p]) => Ok(Request::QueryClients { path: parse_hex(p)? }),
        ("clients", [p, c]) => Ok(Request::QueryClientsPage { path: parse_hex(p)?, cursor: parse(c)? }),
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
        ("routes" | "route" | "paths" | "path" | "clients" | "select" | "set-route" | "set-path"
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn requests_round_trip_and_reject_malformed_and_oversized() {
        let requests = [
            Request::QueryRoutes,
            Request::QueryRoutesPage { cursor: 42 },
            Request::QueryRoute { route: 0x0123_4567_89ab_cdef },
            Request::QueryPaths,
            Request::QueryPathsPage { cursor: 185 },
            Request::QueryPath { path: 0xfedc_ba98_7654_3210 },
            Request::QueryClients { path: 9 },
            Request::QueryClientsPage { path: 9, cursor: 12 },
            Request::SelectRoute { network: IpAddr::V6(Ipv6Addr::UNSPECIFIED), length: 0 },
            Request::SetRoutePolicy { route: 1, expected: 2, policy: Policy { discovery_disabled: true, estimate: Some(1300) } },
            Request::SetPathPolicy { path: 1, expected: 0, policy: Policy::default() },
            Request::GetPlateaus,
            Request::SetPlateaus(vec![1500, 576, 68]),
            Request::GetAging,
            Request::SetAging(Aging::Seconds(600)),
            Request::SetAging(Aging::Infinity),
        ];
        for req in requests {
            let frame = encode_request(&req).unwrap();
            let len = u32::from_be_bytes(frame[..LENGTH_PREFIX].try_into().unwrap()) as usize;
            assert_eq!(len, frame.len() - LENGTH_PREFIX);
            assert_eq!(decode_request(&frame[LENGTH_PREFIX..]), Ok(req));
        }

        for bad in [
            &b""[..],
            b" ",
            b" v1 routes",
            b"v1",
            b"v1 ",
            b"v1  routes",
            b"v1 routes ",
            b"v1 routes extra arg",
            b"v1 route",
            b"v1 route zzzz",
            b"v1 path",
            b"v1 clients",
            b"v1 routes\n",
            b"v1 routes\r",
            b"v1 set-route 1 0 2 -",
            b"v1 set-plateaus",
            b"v1 set-plateaus 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17",
            b"\xff\xfe",
        ] {
            assert_eq!(decode_request(bad), Err(Status::Malformed), "{bad:?}");
        }
        assert_eq!(decode_request(b"v2 routes"), Err(Status::UnknownVersion));
        assert_eq!(decode_request(b"v1 bogus"), Err(Status::UnknownOpcode));
        assert_eq!(decode_request(&[b'x'; MAX_REQUEST_BODY + 1]), Err(Status::Oversized));
        assert_eq!(encode_request(&Request::SetPlateaus(vec![1500; 256])), Err(Status::Oversized));
    }

    #[test]
    fn responses_respect_ok_header_budget_and_reject_invalid_frames() {
        let mut out = Vec::new();
        let exact = "a".repeat(MAX_OK_BODY);
        encode_response(&mut out, Status::Ok, &exact);
        assert_eq!(out.len(), MAX_RESPONSE_FRAME);
        assert_eq!(decode_response(&out[LENGTH_PREFIX..]), Some(Response { status: Status::Ok, body: exact }));

        let one_too_many = "a".repeat(MAX_OK_BODY + 1);
        encode_response(&mut out, Status::Ok, &one_too_many);
        assert_eq!(decode_response(&out[LENGTH_PREFIX..]), Some(Response { status: Status::Capacity, body: String::new() }));

        encode_response(&mut out, Status::Stale, "ignored");
        assert_eq!(decode_response(&out[LENGTH_PREFIX..]), Some(Response { status: Status::Stale, body: String::new() }));
        assert_eq!(decode_response(b"v1 stale\nextra"), None);
        assert_eq!(decode_response(b"v2 ok\n"), None);
        assert_eq!(decode_response(b"v1 ok"), None);
    }
}
