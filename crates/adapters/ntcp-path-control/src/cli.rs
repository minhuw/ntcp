//! The ntcp-pathctl command line (shared by the binary and by embedding
//! tests that run it as a separate process).
//!
//! Usage: ntcp-pathctl SOCKET COMMAND
//!   routes | paths | clients PATH
//!   select PREFIX                          route token of an unambiguous prefix
//!   set route|path TOKEN GENERATION [disable] [estimate=OCTETS]
//!                                          replace the complete policy (CAS)
//!   disable|enable route|path TOKEN        discovery policy (read, then CAS)
//!   estimate route|path TOKEN OCTETS|clear administrative estimate (read, then CAS)
//!   plateaus [VALUE...]                    get or replace the IPv4 plateau table
//!   aging [SECONDS|infinity]               get or set the search aging
//!
//! Output is one `key=value` line per object. Exit status: 0 success, 1 the
//! server refused the request (`status=NAME` on stderr; nothing changed),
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

fn token(text: &str) -> Option<u64> {
    u64::from_str_radix(text, 16).ok()
}

fn kind(text: &str) -> Option<bool> {
    match text {
        "route" => Some(true),
        "path" => Some(false),
        _ => None,
    }
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split(' ')
        .find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
}

fn current(client: &mut Client, route: bool, target: u64) -> Result<(u64, Policy), ClientError> {
    let listing = client.ok(if route {
        &Request::QueryRoutes
    } else {
        &Request::QueryPaths
    })?;
    let hex = format!("{target:016x}");
    let line = listing
        .lines()
        .find(|line| field(line, "token") == Some(hex.as_str()))
        .ok_or(ClientError::Status(Status::Stale))?;
    let generation = field(line, "generation")
        .and_then(|v| v.parse().ok())
        .ok_or(ClientError::Protocol)?;
    let discovery_disabled = match field(line, "disabled") {
        Some("0") => false,
        Some("1") => true,
        _ => return Err(ClientError::Protocol),
    };
    let estimate = match field(line, "estimate") {
        Some("-") => None,
        Some(v) => Some(v.parse().map_err(|_| ClientError::Protocol)?),
        None => return Err(ClientError::Protocol),
    };
    Ok((
        generation,
        Policy {
            discovery_disabled,
            estimate,
        },
    ))
}

fn set(
    client: &mut Client,
    route: bool,
    target: u64,
    expected: u64,
    policy: Policy,
) -> Result<(), ClientError> {
    let request = if route {
        Request::SetRoutePolicy {
            route: target,
            expected,
            policy,
        }
    } else {
        Request::SetPathPolicy {
            path: target,
            expected,
            policy,
        }
    };
    let out = client.ok(&request)?;
    write!(std::io::stdout(), "{out}")?;
    Ok(())
}

fn fail(error: ClientError) -> u8 {
    match error {
        ClientError::Status(status) => {
            eprintln!("status={}", status.name());
            1
        }
        ClientError::Io(e) => {
            eprintln!("error={e}");
            3
        }
        ClientError::Protocol => {
            eprintln!("error=protocol");
            3
        }
    }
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
    let out = match args.as_slice() {
        ["routes"] => client.ok(&Request::QueryRoutes)?,
        ["paths"] => client.ok(&Request::QueryPaths)?,
        ["clients", path] => {
            let Some(path) = token(path) else {
                return Ok(usage());
            };
            client.ok(&Request::QueryClients { path })?
        }
        ["select", text] => {
            let Some((network, length)) = text.split_once('/') else {
                return Ok(usage());
            };
            let (Ok(network), Ok(length)) = (network.parse::<IpAddr>(), length.parse::<u8>())
            else {
                return Ok(usage());
            };
            client.ok(&Request::SelectRoute { network, length })?
        }
        ["set", object, target, generation, rest @ ..] => {
            let (Some(route), Some(target), Ok(expected)) =
                (kind(object), token(target), generation.parse::<u64>())
            else {
                return Ok(usage());
            };
            let mut policy = Policy::default();
            for option in rest {
                match option.strip_prefix("estimate=") {
                    _ if *option == "disable" => policy.discovery_disabled = true,
                    Some(value) => match value.parse() {
                        Ok(v) => policy.estimate = Some(v),
                        Err(_) => return Ok(usage()),
                    },
                    None => return Ok(usage()),
                }
            }
            set(&mut client, route, target, expected, policy)?;
            return Ok(0);
        }
        [action @ ("disable" | "enable"), object, target] => {
            let (Some(route), Some(target)) = (kind(object), token(target)) else {
                return Ok(usage());
            };
            let (expected, mut policy) = current(&mut client, route, target)?;
            policy.discovery_disabled = *action == "disable";
            set(&mut client, route, target, expected, policy)?;
            return Ok(0);
        }
        ["estimate", object, target, value] => {
            let (Some(route), Some(target)) = (kind(object), token(target)) else {
                return Ok(usage());
            };
            let estimate = match *value {
                "clear" => None,
                v => match v.parse() {
                    Ok(v) => Some(v),
                    Err(_) => return Ok(usage()),
                },
            };
            let (expected, mut policy) = current(&mut client, route, target)?;
            policy.estimate = estimate;
            set(&mut client, route, target, expected, policy)?;
            return Ok(0);
        }
        ["plateaus"] => client.ok(&Request::GetPlateaus)?,
        ["plateaus", values @ ..] => {
            if values.len() > PLATEAUS {
                return Ok(usage());
            }
            let Ok(values) = values
                .iter()
                .map(|v| v.parse())
                .collect::<Result<Vec<u32>, _>>()
            else {
                return Ok(usage());
            };
            client.ok(&Request::SetPlateaus(values))?
        }
        ["aging"] => client.ok(&Request::GetAging)?,
        ["aging", value] => {
            let aging = match *value {
                "infinity" => Aging::Infinity,
                v => match v.parse() {
                    Ok(s) => Aging::Seconds(s),
                    Err(_) => return Ok(usage()),
                },
            };
            client.ok(&Request::SetAging(aging))?
        }
        _ => return Ok(usage()),
    };
    write!(std::io::stdout(), "{out}")?;
    Ok(0)
}

/// Run the utility with `args` (`SOCKET COMMAND...`, without the program
/// name), printing to stdout and stderr; returns the exit status.
pub fn main(args: &[String]) -> u8 {
    let Some((socket, rest)) = args.split_first() else {
        return usage();
    };
    match run(Path::new(socket), rest) {
        Ok(code) => code,
        Err(error) => fail(error),
    }
}
