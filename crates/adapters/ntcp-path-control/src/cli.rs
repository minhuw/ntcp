//! The `ntcp-pathctl` CLI (shared by the binary and embedding tests).
//!
//! Exit status: 0 success, 1 server refusal (`status=NAME` on stderr),
//! 2 usage error, 3 I/O or protocol failure.

use crate::client::{Client, ClientError};
use crate::protocol::{Aging, PLATEAUS, Policy, Request, Status};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

fn usage() -> u8 {
    eprintln!(
        "usage: ntcp-pathctl SOCKET (routes | paths | clients PATH | select PREFIX | \
         set route|path TOKEN GENERATION [disable] [estimate=OCTETS] | \
         disable|enable route|path TOKEN | estimate route|path TOKEN OCTETS|clear | \
         plateaus [VALUE...] | aging [SECONDS|infinity])"
    );
    2
}

fn token(s: &str) -> Option<u64> { u64::from_str_radix(s, 16).ok() }
fn kind(s: &str) -> Option<bool> { match s { "route" => Some(true), "path" => Some(false), _ => None } }

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split(' ').find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
}

fn current(client: &mut Client, route: bool, target: u64) -> Result<(u64, Policy), ClientError> {
    let listing = client.ok(if route { &Request::QueryRoutes } else { &Request::QueryPaths })?;
    let hex = format!("{target:016x}");
    let line = listing.lines().find(|l| field(l, "token") == Some(hex.as_str()))
        .ok_or(ClientError::Status(Status::Stale))?;
    let generation = field(line, "generation").and_then(|v| v.parse().ok()).ok_or(ClientError::Protocol)?;
    let discovery_disabled = match field(line, "disabled") {
        Some("0") => false, Some("1") => true, _ => return Err(ClientError::Protocol),
    };
    let estimate = match field(line, "estimate") {
        Some("-") => None,
        Some(v) => Some(v.parse().map_err(|_| ClientError::Protocol)?),
        None => return Err(ClientError::Protocol),
    };
    Ok((generation, Policy { discovery_disabled, estimate }))
}

fn set_req(route: bool, target: u64, expected: u64, policy: Policy) -> Request {
    if route { Request::SetRoutePolicy { route: target, expected, policy } }
    else { Request::SetPathPolicy { path: target, expected, policy } }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//# - Change the PMTU value associated with a given route.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//# It is suggested that an implementation provides a way for a system utility program to:
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//# - Specify that Path MTU Discovery not be done on a given path.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//# - Change the PMTU value associated with a given path.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//# We suggest that an implementation provide a way for a system utility program to:
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//# - Specify that PMTU Discovery not be done on a given route.
fn run(socket: &Path, args: &[String]) -> Result<u8, ClientError> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut client = Client::connect(socket)?;
    let req = match args.as_slice() {
        ["routes"] => Request::QueryRoutes,
        ["paths"] => Request::QueryPaths,
        ["clients", p] => match token(p) { Some(path) => Request::QueryClients { path }, None => return Ok(usage()) },
        ["select", text] => {
            let Some((net, len)) = text.split_once('/') else { return Ok(usage()); };
            let (Ok(network), Ok(length)) = (net.parse::<IpAddr>(), len.parse::<u8>()) else { return Ok(usage()); };
            Request::SelectRoute { network, length }
        }
        ["set", obj, tgt, gen_s, rest @ ..] => {
            let (Some(route), Some(target), Ok(expected)) = (kind(obj), token(tgt), gen_s.parse()) else {
                return Ok(usage());
            };
            let mut policy = Policy::default();
            for opt in rest {
                if *opt == "disable" {
                    policy.discovery_disabled = true;
                } else if let Some(Ok(v)) = opt.strip_prefix("estimate=").map(str::parse) {
                    policy.estimate = Some(v);
                } else {
                    return Ok(usage());
                }
            }
            set_req(route, target, expected, policy)
        }
        [act @ ("disable" | "enable"), obj, tgt] => {
            let (Some(route), Some(target)) = (kind(obj), token(tgt)) else { return Ok(usage()); };
            let (expected, mut policy) = current(&mut client, route, target)?;
            policy.discovery_disabled = *act == "disable";
            set_req(route, target, expected, policy)
        }
        ["estimate", obj, tgt, val] => {
            let (Some(route), Some(target)) = (kind(obj), token(tgt)) else { return Ok(usage()); };
            let est = match *val { "clear" => None, v => match v.parse() { Ok(n) => Some(n), Err(_) => return Ok(usage()) } };
            let (expected, mut policy) = current(&mut client, route, target)?;
            policy.estimate = est;
            set_req(route, target, expected, policy)
        }
        ["plateaus"] => Request::GetPlateaus,
        ["plateaus", vals @ ..] => {
            if vals.len() > PLATEAUS { return Ok(usage()); }
            let Ok(values) = vals.iter().map(|v| v.parse()).collect::<Result<Vec<u32>, _>>() else {
                return Ok(usage());
            };
            Request::SetPlateaus(values)
        }
        ["aging"] => Request::GetAging,
        ["aging", val] => match *val {
            "infinity" => Request::SetAging(Aging::Infinity),
            v => match v.parse() { Ok(s) => Request::SetAging(Aging::Seconds(s)), Err(_) => return Ok(usage()) },
        },
        _ => return Ok(usage()),
    };
    let out = client.ok(&req)?;
    write!(std::io::stdout(), "{out}")?;
    Ok(0)
}

/// Run the utility with `args` (`SOCKET COMMAND...`, without program name); returns exit status.
pub fn main(args: &[String]) -> u8 {
    let Some((socket, rest)) = args.split_first() else { return usage(); };
    match run(Path::new(socket), rest) {
        Ok(code) => code,
        Err(ClientError::Status(s)) => { eprintln!("status={}", s.name()); 1 }
        Err(ClientError::Io(e)) => { eprintln!("error={e}"); 3 }
        Err(ClientError::Protocol) => { eprintln!("error=protocol"); 3 }
    }
}
