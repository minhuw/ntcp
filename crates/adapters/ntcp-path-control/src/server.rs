//! The local control server, served from the Host owner's loop.
//!
//! Opt-in local Unix stream socket (0600 inside an owner-private 0700
//! directory), authorized per connection via kernel `SO_PEERCRED` against an
//! explicit uid allow-list (defaulting to the owner's euid, fail-closed, no
//! root bypass). All socket I/O uses direct nonblocking Linux syscalls so an
//! `LD_PRELOAD` interposer serving this from its owner thread never re-enters
//! itself.

use crate::protocol::{
    self, Aging, LENGTH_PREFIX, MAX_REQUEST_BODY, MAX_REQUEST_FRAME, MAX_RESPONSE_BODY,
    MAX_RESPONSE_FRAME, Policy, Request, Status,
};
use libc::c_long;
use ntcp::{AdministrativeClip, AdministrativeDeferral, AdministrativeSearch, Endpoint, Instant, SearchAging};
use ntcp_host::path::{
    self, AdminChange, AdminPolicy, AdminTarget, EstimateProvenance, PathStatus, PolicySource,
};
use ntcp_host::{AdminClient, Administration, Host};
use std::collections::hash_map::RandomState;
use std::ffi::{CString, OsStr};
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hash};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const SLOTS: usize = 4;
pub const FRAME_SECONDS: u64 = 2;
pub const IDLE_SECONDS: u64 = 10;
/// Largest uid allow-list: a handful of administrative accounts.
pub const MAX_ALLOWED_UIDS: usize = 16;

/// Owner configuration of the control socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlConfig {
    pub socket: PathBuf,
    /// Allowed peer uids; empty means the owner's effective uid only.
    pub allow_uids: Vec<u32>,
}

impl ControlConfig {
    /// Parse a comma-separated uid list (`control.allow_uids`,
    /// `NTCP_CONTROL_ALLOW_UIDS`).
    pub fn parse_uids(text: &str) -> io::Result<Vec<u32>> {
        let uids = text
            .split(',')
            .map(|uid| {
                uid.trim()
                    .parse::<u32>()
                    .map_err(|_| invalid("invalid uid"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        if uids.is_empty() || uids.len() > MAX_ALLOWED_UIDS {
            return Err(invalid("invalid uid allow-list"));
        }
        Ok(uids)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn sys(result: c_long) -> io::Result<c_long> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

struct Fd(i32);

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { libc::syscall(libc::SYS_close, self.0) };
    }
}

fn lstat(path: &CString) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    sys(unsafe {
        libc::syscall(
            libc::SYS_newfstatat,
            libc::AT_FDCWD,
            path.as_ptr(),
            &mut st as *mut libc::stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(st)
}

fn euid() -> u32 {
    unsafe { libc::syscall(libc::SYS_geteuid) as u32 }
}

fn address(path: &CString) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        return Err(invalid("control socket pathname too long"));
    }
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = src as libc::c_char;
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

fn unix_socket() -> io::Result<Fd> {
    let fd = sys(unsafe {
        libc::syscall(
            libc::SYS_socket,
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    })?;
    Ok(Fd(fd as i32))
}

/// Validate the private directory of `socket`: absolute, a real directory
/// owned by `owner` with no group or other permission bits.
pub fn validate_private_directory(socket: &Path, owner: u32) -> io::Result<()> {
    if !socket.is_absolute() || socket.file_name().is_none() {
        return Err(invalid("control socket pathname must be absolute"));
    }
    let parent = socket
        .parent()
        .ok_or_else(|| invalid("control socket has no directory"))?;
    let dir = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| invalid("control socket pathname contains NUL"))?;
    let st = lstat(&dir)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control socket directory is not a real directory",
        ));
    }
    if st.st_uid != owner || st.st_mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control socket directory is not private to the owner",
        ));
    }
    Ok(())
}

struct Slot {
    fd: Fd,
    input: [u8; MAX_REQUEST_FRAME],
    filled: usize,
    output: Vec<u8>,
    written: usize,
    close_after: bool,
    deadline: Instant,
}

pub struct Server {
    listener: Fd,
    path: CString,
    bound: (libc::dev_t, libc::ino_t),
    allow: Vec<u32>,
    slots: Vec<Option<Slot>>,
    capability: Administration,
    key: RandomState,
    frame_units: u64,
    idle_units: u64,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Ok(st) = lstat(&self.path)
            && (st.st_dev, st.st_ino) == self.bound
        {
            unsafe { libc::syscall(libc::SYS_unlinkat, libc::AT_FDCWD, self.path.as_ptr(), 0) };
        }
    }
}

fn status_of(error: ntcp_host::Error) -> Status {
    use ntcp_host::Error as E;
    use path::Error as P;
    match error {
        E::Unauthorized => Status::Unauthorized,
        E::Path(P::StaleGeneration | P::StaleHandle | P::Invalidated | P::SelectionChanged) => {
            Status::Stale
        }
        E::Path(P::NoRoute | P::ForeignContext) => Status::NotFound,
        E::Path(P::Ambiguous) => Status::Ambiguous,
        E::Path(P::InvalidArgument) => Status::Invalid,
        E::Endpoint(ntcp::EndpointError::Connection(ntcp::Error::InvalidArgument)) => {
            Status::Invalid
        }
        E::Endpoint(ntcp::EndpointError::OutputReserved) => Status::Busy,
        E::Path(P::Capacity | P::Allocation | P::Exhausted) | E::Capacity | E::Allocation => {
            Status::Capacity
        }
        _ => Status::Failed,
    }
}

fn opt_u32(v: Option<u32>) -> String {
    v.map_or("-".into(), |v| v.to_string())
}

fn source_name(s: PolicySource) -> &'static str {
    match s {
        PolicySource::Route => "route",
        PolicySource::Path => "path",
        PolicySource::RouteAndPath => "route+path",
    }
}

fn provenance_name(p: EstimateProvenance) -> &'static str {
    match p {
        EstimateProvenance::Unlearned => "unlearned",
        EstimateProvenance::Learned => "learned",
        EstimateProvenance::OwnerTrustedApplication => "ownertrustedapplication",
        EstimateProvenance::Administrative => "administrative",
    }
}

fn push_prefix(out: &mut String, p: path::IpPrefix) {
    let _ = write!(out, "{}/{}", p.network(), p.length());
}

impl Server {
    /// Create the listening socket for `config` on the owner thread.
    pub fn bind(
        config: &ControlConfig,
        capability: Administration,
        timebase: ntcp::CallerTimebase,
    ) -> io::Result<Self> {
        let owner = euid();
        validate_private_directory(&config.socket, owner)?;
        if config.allow_uids.len() > MAX_ALLOWED_UIDS {
            return Err(invalid("invalid uid allow-list"));
        }
        let path = CString::new(config.socket.as_os_str().as_bytes())
            .map_err(|_| invalid("control socket pathname contains NUL"))?;
        let (addr, len) = address(&path)?;
        match lstat(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(st) => {
                if st.st_mode & libc::S_IFMT != libc::S_IFSOCK || st.st_uid != owner {
                    return Err(io::Error::from(io::ErrorKind::AlreadyExists));
                }
                let probe = unix_socket()?;
                let refused = sys(unsafe {
                    libc::syscall(
                        libc::SYS_connect,
                        probe.0,
                        &addr as *const libc::sockaddr_un,
                        len,
                    )
                })
                .err()
                .is_some_and(|e| e.raw_os_error() == Some(libc::ECONNREFUSED));
                if !refused {
                    return Err(io::Error::from(io::ErrorKind::AddrInUse));
                }
                sys(unsafe {
                    libc::syscall(libc::SYS_unlinkat, libc::AT_FDCWD, path.as_ptr(), 0)
                })?;
            }
        }
        let listener = unix_socket()?;
        sys(unsafe {
            libc::syscall(
                libc::SYS_bind,
                listener.0,
                &addr as *const libc::sockaddr_un,
                len,
            )
        })?;
        let st = lstat(&path)?;
        let server = Self {
            listener,
            path,
            bound: (st.st_dev, st.st_ino),
            allow: if config.allow_uids.is_empty() {
                vec![owner]
            } else {
                config.allow_uids.clone()
            },
            slots: (0..SLOTS).map(|_| None).collect(),
            capability,
            key: RandomState::new(),
            frame_units: FRAME_SECONDS
                .checked_mul(timebase.units_per_second)
                .ok_or_else(|| invalid("caller timebase"))?,
            idle_units: IDLE_SECONDS
                .checked_mul(timebase.units_per_second)
                .ok_or_else(|| invalid("caller timebase"))?,
        };
        sys(unsafe {
            libc::syscall(
                libc::SYS_fchmodat,
                libc::AT_FDCWD,
                server.path.as_ptr(),
                0o600,
                0,
            )
        })?;
        sys(unsafe { libc::syscall(libc::SYS_listen, server.listener.0, SLOTS as i32) })?;
        Ok(server)
    }

    pub fn path(&self) -> &Path {
        Path::new(OsStr::from_bytes(self.path.as_bytes()))
    }

    /// One bounded service pass at owner caller time `now`.
    pub fn service(&mut self, host: &mut Host, endpoint: &mut Endpoint, now: Instant) {
        self.accept(now);
        for index in 0..SLOTS {
            if self.slots[index].is_some() && !self.service_slot(index, host, endpoint, now) {
                self.slots[index] = None;
            }
        }
    }

    fn accept(&mut self, now: Instant) {
        for _ in 0..SLOTS {
            let Ok(fd) = sys(unsafe {
                libc::syscall(
                    libc::SYS_accept4,
                    self.listener.0,
                    std::ptr::null_mut::<libc::sockaddr>(),
                    std::ptr::null_mut::<libc::socklen_t>(),
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            }) else {
                return;
            };
            let fd = Fd(fd as i32);
            let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let credential = sys(unsafe {
                libc::syscall(
                    libc::SYS_getsockopt,
                    fd.0,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    &mut cred as *mut libc::ucred,
                    &mut len as *mut libc::socklen_t,
                )
            });
            if credential.is_err() || len as usize != std::mem::size_of::<libc::ucred>() {
                continue;
            }
            if !self.allow.contains(&cred.uid) {
                refuse(&fd, Status::Unauthorized);
                continue;
            }
            let sndbuf = MAX_RESPONSE_FRAME as libc::c_int;
            if sys(unsafe {
                libc::syscall(
                    libc::SYS_setsockopt,
                    fd.0,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    &sndbuf as *const libc::c_int,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            })
            .is_err()
            {
                continue;
            }
            let Some(free) = self.slots.iter().position(Option::is_none) else {
                refuse(&fd, Status::Busy);
                continue;
            };
            self.slots[free] = Some(Slot {
                fd,
                input: [0; MAX_REQUEST_FRAME],
                filled: 0,
                output: Vec::new(),
                written: 0,
                close_after: false,
                deadline: now.saturating_add(self.idle_units),
            });
        }
    }

    fn service_slot(
        &mut self,
        index: usize,
        host: &mut Host,
        endpoint: &mut Endpoint,
        now: Instant,
    ) -> bool {
        let frame_units = self.frame_units;
        let idle_units = self.idle_units;
        let slot = self.slots[index].as_mut().unwrap();
        if slot.written < slot.output.len() {
            match send(&slot.fd, &slot.output[slot.written..]) {
                Ok(n) => slot.written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return false,
            }
            if slot.written < slot.output.len() {
                return now < slot.deadline;
            }
            if slot.close_after {
                return false;
            }
            slot.output.clear();
            slot.written = 0;
            slot.deadline = now.saturating_add(idle_units);
            return true;
        }
        let want = if slot.filled < LENGTH_PREFIX {
            LENGTH_PREFIX
        } else {
            let body = u32::from_be_bytes(slot.input[..LENGTH_PREFIX].try_into().unwrap()) as usize;
            LENGTH_PREFIX + body
        };
        let was_empty = slot.filled == 0;
        match sys(unsafe {
            libc::syscall(
                libc::SYS_recvfrom,
                slot.fd.0,
                slot.input[slot.filled..want].as_mut_ptr(),
                want - slot.filled,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut::<libc::sockaddr>(),
                std::ptr::null_mut::<libc::socklen_t>(),
            )
        }) {
            Ok(0) => return false,
            Ok(n) => slot.filled += n as usize,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return now < slot.deadline,
            Err(_) => return false,
        }
        if was_empty {
            slot.deadline = now.saturating_add(frame_units);
        }
        if slot.filled == LENGTH_PREFIX {
            let body = u32::from_be_bytes(slot.input[..LENGTH_PREFIX].try_into().unwrap()) as usize;
            if body > MAX_REQUEST_BODY {
                self.reply(index, now, Status::Oversized, "", true);
                return true;
            }
        }
        let slot = self.slots[index].as_ref().unwrap();
        if slot.filled < LENGTH_PREFIX
            || slot.filled
                < LENGTH_PREFIX
                    + u32::from_be_bytes(slot.input[..LENGTH_PREFIX].try_into().unwrap()) as usize
        {
            return now < slot.deadline;
        }
        let mut body = [0u8; MAX_REQUEST_BODY];
        let len = slot.filled - LENGTH_PREFIX;
        body[..len].copy_from_slice(&slot.input[LENGTH_PREFIX..slot.filled]);
        self.slots[index].as_mut().unwrap().filled = 0;
        match protocol::decode_request(&body[..len]) {
            Err(status) => self.reply(index, now, status, "", false),
            Ok(request) => match self.dispatch(host, endpoint, now, request) {
                Ok(text) => self.reply(index, now, Status::Ok, &text, false),
                Err(status) => self.reply(index, now, status, "", false),
            },
        }
        true
    }

    fn reply(&mut self, index: usize, now: Instant, status: Status, body: &str, close_after: bool) {
        let frame_units = self.frame_units;
        let slot = self.slots[index].as_mut().unwrap();
        protocol::encode_response(&mut slot.output, status, body);
        slot.written = 0;
        slot.close_after = close_after;
        slot.deadline = now.saturating_add(frame_units);
    }

    fn token(&self, value: impl Hash) -> u64 {
        self.key.hash_one(value)
    }

    fn find<T: Copy>(
        &self,
        candidates: impl Iterator<Item = (T, u64)>,
        token: u64,
    ) -> Result<T, Status> {
        let mut found = None;
        for (object, t) in candidates {
            if t == token {
                if found.is_some() {
                    return Err(Status::Ambiguous);
                }
                found = Some(object);
            }
        }
        found.ok_or(Status::Stale)
    }

    fn find_route(&self, host: &Host, token: u64) -> Result<path::RouteId, Status> {
        let iter = host
            .admin_routes(&self.capability)
            .map_err(status_of)?
            .map(|r| (r.route, self.token(r.route)));
        self.find(iter, token)
    }

    fn find_path(&self, host: &Host, token: u64) -> Result<path::PathId, Status> {
        let iter = host
            .admin_paths(&self.capability)
            .map_err(status_of)?
            .map(|p| (p.snapshot.path(), self.token(p.snapshot.path())));
        self.find(iter, token)
    }

    fn format_routes(&self, host: &Host) -> Result<String, Status> {
        let mut out = String::new();
        for r in host.admin_routes(&self.capability).map_err(status_of)? {
            let d = r.definition;
            let _ = write!(
                out,
                "route token={:016x} generation={} destination=",
                self.token(r.route),
                r.generation,
            );
            push_prefix(&mut out, d.destination);
            out.push_str(" source=");
            match d.source {
                Some(s) => push_prefix(&mut out, s),
                None => out.push('-'),
            }
            let _ = write!(
                out,
                " dscp={} link={:016x} next_hop=",
                d.dscp.map_or("-".into(), |d| d.value().to_string()),
                self.token(d.link),
            );
            match d.next_hop {
                path::NextHop::OnLink => out.push_str("on-link"),
                path::NextHop::Gateway(a) => {
                    let _ = write!(out, "gateway:{}", a.address());
                }
                path::NextHop::Forwarder(id) => {
                    let _ = write!(out, "forwarder:{}", id.0);
                }
            }
            let _ = writeln!(
                out,
                " metric={} disabled={} estimate={}",
                d.metric,
                u8::from(r.policy.discovery_disabled),
                opt_u32(r.policy.estimate),
            );
            if out.len() > MAX_RESPONSE_BODY {
                return Err(Status::Capacity);
            }
        }
        Ok(out)
    }

    fn format_paths(&self, host: &Host, endpoint: &Endpoint) -> Result<String, Status> {
        let mut out = String::new();
        for a in host.admin_paths(&self.capability).map_err(status_of)? {
            let s = a.snapshot;
            let key = s.key();
            let clients = host
                .admin_clients(&self.capability, endpoint, s.path())
                .map_or(0, |c| c.count());
            let next_hop = match key.next_hop() {
                path::ResolvedNextHop::Address(a) => a.address().to_string(),
                path::ResolvedNextHop::Forwarder(id) => format!("forwarder:{}", id.0),
            };
            let route_policy = a.route_policy.map_or("-".into(), |p| {
                format!(
                    "{}/{}",
                    u8::from(p.discovery_disabled),
                    opt_u32(p.estimate)
                )
            });
            let admin_est = a
                .effective
                .estimate
                .map_or("-".into(), |e| format!("{}:{}", e.value, source_name(e.source)));
            let accepted = a.accepted.map_or("-".into(), |e| {
                format!("{}:{}", e.value, provenance_name(e.provenance))
            });
            let _ = writeln!(
                out,
                "path token={:016x} generation={} version={} valid={} route={:016x} source={} destination={} \
                 forwarding={} next_hop={} dscp={} pins={} disabled={} estimate={} route_policy={} \
                 effective_disabled={} administrative_estimate={} accepted={} first_hop={} learned={} \
                 restriction={} budget={} retry_not_before={} negative_revision={} discovery_revision={} clients={}",
                self.token(s.path()),
                a.generation,
                s.version(),
                u8::from(s.status() == PathStatus::Valid),
                self.token(key.route()),
                key.source_address().address(),
                key.destination().address(),
                key.forwarding_destination().address(),
                next_hop,
                key.dscp().value(),
                u32::try_from(a.pins).unwrap_or(u32::MAX),
                u8::from(a.policy.discovery_disabled),
                opt_u32(a.policy.estimate),
                route_policy,
                a.effective.discovery_disabled.map_or("-", source_name),
                admin_est,
                accepted,
                s.first_hop_mtu(),
                opt_u32(s.learned_mtu()),
                opt_u32(s.administrative_restriction()),
                opt_u32(s.ip_packet_budget().ok()),
                s.retry_not_before(),
                s.negative_revision(),
                s.discovery_revision(),
                u16::try_from(clients).unwrap_or(u16::MAX),
            );
            if out.len() > MAX_RESPONSE_BODY {
                return Err(Status::Capacity);
            }
        }
        Ok(out)
    }

    fn format_clients(
        &self,
        host: &Host,
        endpoint: &Endpoint,
        path: path::PathId,
    ) -> Result<String, Status> {
        let mut out = String::new();
        for report in host
            .admin_clients(&self.capability, endpoint, path)
            .map_err(status_of)?
        {
            let (kind, id) = match report.client {
                AdminClient::Tcp(c) => ("tcp", self.token(format!("{c:?}"))),
                AdminClient::Udp(f) => ("udp", self.token(format!("{f:?}"))),
                AdminClient::OutputLease(a) => ("outputlease", self.token(format!("{a:?}"))),
                AdminClient::Adjunct => ("adjunct", 0),
                AdminClient::Echo { queued } => ("echo", queued as u64),
            };
            let transport = report.transport.map_or("-".into(), |t| {
                format!(
                    "peer_mss:{},user_mss:{},local_mss:{},allocation:{},payload_limit:{},destination_mtu:{},effective_mss:{}",
                    t.peer_mss,
                    t.user_mss.map_or("-".into(), |v| v.to_string()),
                    t.local_mss,
                    u32::try_from(t.allocation).unwrap_or(u32::MAX),
                    t.send_ip_payload_limit,
                    opt_u32(t.destination_mtu),
                    u32::try_from(t.effective_mss).unwrap_or(u32::MAX),
                )
            });
            let search = match report.search {
                None => "-".to_string(),
                Some(AdministrativeSearch::Pending { target, deferred }) => {
                    let reason = match deferred {
                        None => "-",
                        Some(AdministrativeDeferral::Hold) => "hold",
                        Some(AdministrativeDeferral::Cooldown) => "cooldown",
                        Some(AdministrativeDeferral::LossRecovery) => "loss-recovery",
                        Some(AdministrativeDeferral::DataOrWindow) => "data-or-window",
                        Some(AdministrativeDeferral::DiscoveryDisabled) => "discovery-disabled",
                    };
                    format!("pending:{target}:{reason}")
                }
                Some(AdministrativeSearch::Attempted {
                    target,
                    size,
                    clipped,
                }) => {
                    let reason = match clipped {
                        None => "-",
                        Some(AdministrativeClip::SearchHigh) => "search-high",
                        Some(AdministrativeClip::Transport) => "transport",
                        Some(AdministrativeClip::SearchLow) => "search-low",
                    };
                    format!("attempted:{target}:{size}:{reason}")
                }
            };
            let _ = writeln!(
                out,
                "client kind={kind} id={id:016x} usable={} transport={transport} search={search}",
                opt_u32(report.usable_ip_packet),
            );
            if out.len() > MAX_RESPONSE_BODY {
                return Err(Status::Capacity);
            }
        }
        Ok(out)
    }

    fn dispatch(
        &mut self,
        host: &mut Host,
        endpoint: &mut Endpoint,
        now: Instant,
        request: Request,
    ) -> Result<String, Status> {
        let cap = self.capability.clone();
        match request {
            Request::QueryRoutes => self.format_routes(host),
            Request::QueryPaths => self.format_paths(host, endpoint),
            Request::QueryClients { path } => {
                let id = self.find_path(host, path)?;
                self.format_clients(host, endpoint, id)
            }
            Request::SelectRoute { network, length } => {
                let prefix = path::IpPrefix::new(network, length).map_err(|_| Status::Invalid)?;
                let route = host.admin_select_route(&cap, prefix).map_err(status_of)?;
                Ok(format!("route token={:016x}\n", self.token(route)))
            }
            Request::SetRoutePolicy {
                route,
                expected,
                policy,
            } => {
                let id = self.find_route(host, route)?;
                self.apply(host, endpoint, now, AdminTarget::Route(id), expected, policy)
            }
            Request::SetPathPolicy {
                path,
                expected,
                policy,
            } => {
                let id = self.find_path(host, path)?;
                self.apply(host, endpoint, now, AdminTarget::Path(id), expected, policy)
            }
            Request::GetPlateaus => {
                let table = host.admin_ipv4_plateaus(&cap).map_err(status_of)?;
                let values: Vec<String> = table.as_slice().iter().map(u32::to_string).collect();
                Ok(format!("plateaus={}\n", values.join(",")))
            }
            Request::SetPlateaus(values) => {
                let table = path::Ipv4Plateaus::new(&values).map_err(|_| Status::Invalid)?;
                host.admin_set_ipv4_plateaus(&cap, endpoint, table)
                    .map_err(status_of)?;
                Ok("applied plateaus\n".into())
            }
            Request::GetAging => Ok(match host.admin_search_aging(&cap).map_err(status_of)? {
                None => "aging=creation-policy\n".into(),
                Some(SearchAging::Infinity) => "aging=infinity\n".into(),
                Some(SearchAging::Seconds(s)) => format!("aging={s}\n"),
            }),
            Request::SetAging(aging) => {
                let aging = match aging {
                    Aging::Seconds(s) => SearchAging::Seconds(s),
                    Aging::Infinity => SearchAging::Infinity,
                };
                host.admin_set_search_aging(&cap, endpoint, now, aging)
                    .map_err(status_of)?;
                Ok("applied aging\n".into())
            }
        }
    }

    fn apply(
        &self,
        host: &mut Host,
        endpoint: &mut Endpoint,
        now: Instant,
        target: AdminTarget,
        expected: u64,
        requested: Policy,
    ) -> Result<String, Status> {
        let change = AdminChange {
            target,
            expected,
            policy: AdminPolicy {
                discovery_disabled: requested.discovery_disabled,
                estimate: requested.estimate,
            },
        };
        let candidate = host
            .admin_validate(&self.capability, now, change)
            .map_err(status_of)?;
        let affected = host
            .admin_affected(&self.capability, &candidate)
            .map_err(status_of)?
            .count();
        let generation = host
            .admin_apply(&self.capability, endpoint, candidate)
            .map_err(status_of)?;
        Ok(format!(
            "applied generation={generation} affected_paths={}\n",
            u32::try_from(affected).unwrap_or(u32::MAX)
        ))
    }
}

fn refuse(fd: &Fd, status: Status) {
    let mut reply = Vec::with_capacity(32);
    protocol::encode_response(&mut reply, status, "");
    let _ = send(fd, &reply);
}

fn send(fd: &Fd, bytes: &[u8]) -> io::Result<usize> {
    sys(unsafe {
        libc::syscall(
            libc::SYS_sendto,
            fd.0,
            bytes.as_ptr(),
            bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            std::ptr::null::<libc::sockaddr>(),
            0,
        )
    })
    .map(|n| n as usize)
}
