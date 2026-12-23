//! Local control server served from the Host owner loop.
//!
//! Opt-in Unix stream socket (0600 inside an owner-private 0700 directory),
//! per-connection `SO_PEERCRED` uid allow-list (default owner euid, fail-closed,
//! no root bypass). All I/O uses direct nonblocking Linux syscalls so an
//! `LD_PRELOAD` interposer never re-enters itself.

use crate::protocol::{
    self, Aging, LENGTH_PREFIX, MAX_OK_BODY, MAX_REQUEST_BODY, MAX_REQUEST_FRAME,
    MAX_RESPONSE_FRAME, Policy, Request, Status,
};
use libc::{c_int, c_long, sockaddr, sockaddr_un, socklen_t};
use ntcp::{AdministrativeClip, AdministrativeDeferral, AdministrativeSearch, Endpoint, Instant, SearchAging};
use ntcp_host::path::{
    self, AdminChange, AdminPolicy, AdminTarget, EstimateProvenance, PathStatus, PolicySource,
};
use ntcp_host::{AdminClient, Administration, Host};
use std::collections::hash_map::RandomState;
use std::ffi::{CString, OsStr};
use std::fmt::{self, Write as _};
use std::hash::{BuildHasher, Hash};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const SLOTS: usize = 4;
pub const FRAME_SECONDS: u64 = 2;
pub const IDLE_SECONDS: u64 = 10;
pub const MAX_ALLOWED_UIDS: usize = 16;

/// Owner configuration of the control socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlConfig {
    pub socket: PathBuf,
    /// Allowed peer uids; empty means the owner's effective uid only.
    pub allow_uids: Vec<u32>,
}

impl ControlConfig {
    /// Parse a comma-separated uid list (`control.allow_uids`, `NTCP_CONTROL_ALLOW_UIDS`).
    pub fn parse_uids(text: &str) -> io::Result<Vec<u32>> {
        let uids = text.split(',')
            .map(|u| u.trim().parse::<u32>().map_err(|_| invalid("invalid uid")))
            .collect::<io::Result<Vec<_>>>()?;
        if uids.is_empty() || uids.len() > MAX_ALLOWED_UIDS { return Err(invalid("invalid uid allow-list")); }
        Ok(uids)
    }
}

fn invalid(msg: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, msg) }
fn denied(msg: &'static str) -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, msg) }
fn sys(r: c_long) -> io::Result<c_long> { if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) } }

struct Fd(i32);
impl Drop for Fd { fn drop(&mut self) { unsafe { libc::syscall(libc::SYS_close, self.0) }; } }

fn lstat(path: &CString) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    sys(unsafe { libc::syscall(libc::SYS_newfstatat, libc::AT_FDCWD, path.as_ptr(), &mut st as *mut libc::stat, libc::AT_SYMLINK_NOFOLLOW) })?;
    Ok(st)
}

fn unlink(path: &CString) -> io::Result<c_long> {
    sys(unsafe { libc::syscall(libc::SYS_unlinkat, libc::AT_FDCWD, path.as_ptr(), 0) })
}

fn euid() -> u32 { unsafe { libc::syscall(libc::SYS_geteuid) as u32 } }

fn address(path: &CString) -> io::Result<(sockaddr_un, socklen_t)> {
    let mut addr: sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_bytes();
    if bytes.len() >= addr.sun_path.len() { return Err(invalid("control socket pathname too long")); }
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes) { *dst = src as libc::c_char; }
    Ok((addr, (std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1) as socklen_t))
}

fn unix_socket() -> io::Result<Fd> {
    let fd = sys(unsafe { libc::syscall(libc::SYS_socket, libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) })?;
    Ok(Fd(fd as i32))
}

/// Validate the private directory of `socket`: absolute, real directory owned by `owner`, mode & 0o077 == 0.
pub fn validate_private_directory(socket: &Path, owner: u32) -> io::Result<()> {
    if !socket.is_absolute() || socket.file_name().is_none() { return Err(invalid("control socket pathname must be absolute")); }
    let parent = socket.parent().ok_or_else(|| invalid("control socket has no directory"))?;
    let dir = CString::new(parent.as_os_str().as_bytes()).map_err(|_| invalid("control socket pathname contains NUL"))?;
    let st = lstat(&dir)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR { return Err(denied("control socket directory is not a real directory")); }
    if st.st_uid != owner || st.st_mode & 0o077 != 0 { return Err(denied("control socket directory is not private to the owner")); }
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
        if let Ok(st) = lstat(&self.path) && (st.st_dev, st.st_ino) == self.bound { let _ = unlink(&self.path); }
    }
}

fn status_of(error: ntcp_host::Error) -> Status {
    use ntcp_host::Error as E;
    use path::Error as P;
    match error {
        E::Unauthorized => Status::Unauthorized,
        E::Path(P::StaleGeneration | P::StaleHandle | P::Invalidated | P::SelectionChanged) => Status::Stale,
        E::Path(P::NoRoute | P::ForeignContext) => Status::NotFound,
        E::Path(P::Ambiguous) => Status::Ambiguous,
        E::Path(P::InvalidArgument) | E::Endpoint(ntcp::EndpointError::Connection(ntcp::Error::InvalidArgument)) => Status::Invalid,
        E::Endpoint(ntcp::EndpointError::OutputReserved | ntcp::EndpointError::FastPathPending) => Status::Busy,
        E::Path(P::Capacity | P::Allocation | P::Exhausted) | E::Capacity | E::Allocation => Status::Capacity,
        _ => Status::Failed,
    }
}

struct Opt<T>(Option<T>);
impl<T: fmt::Display> fmt::Display for Opt<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { match &self.0 { Some(v) => v.fmt(f), None => f.write_str("-") } }
}

fn disp(f: impl Fn(&mut fmt::Formatter<'_>) -> fmt::Result) -> impl fmt::Display {
    struct D<F>(F);
    impl<F: Fn(&mut fmt::Formatter<'_>) -> fmt::Result> fmt::Display for D<F> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { (self.0)(f) }
    }
    D(f)
}

fn source_name(s: PolicySource) -> &'static str {
    match s { PolicySource::Route => "route", PolicySource::Path => "path", PolicySource::RouteAndPath => "route+path" }
}

fn provenance_name(p: EstimateProvenance) -> &'static str {
    match p {
        EstimateProvenance::Unlearned => "unlearned",
        EstimateProvenance::Learned => "learned",
        EstimateProvenance::OwnerTrustedApplication => "ownertrustedapplication",
        EstimateProvenance::Administrative => "administrative",
    }
}

fn body_len(buf: &[u8; MAX_REQUEST_FRAME]) -> usize { u32::from_be_bytes(buf[..LENGTH_PREFIX].try_into().unwrap()) as usize }

impl Server {
    /// Create the listening socket for `config` on the owner thread.
    pub fn bind(config: &ControlConfig, capability: Administration, timebase: ntcp::CallerTimebase) -> io::Result<Self> {
        let owner = euid();
        validate_private_directory(&config.socket, owner)?;
        if config.allow_uids.len() > MAX_ALLOWED_UIDS { return Err(invalid("invalid uid allow-list")); }
        if timebase.units_per_second == 0 { return Err(invalid("caller timebase")); }
        let scale = |secs: u64| secs.checked_mul(timebase.units_per_second).ok_or_else(|| invalid("caller timebase"));
        let (frame_units, idle_units) = (scale(FRAME_SECONDS)?, scale(IDLE_SECONDS)?);
        let path = CString::new(config.socket.as_os_str().as_bytes()).map_err(|_| invalid("control socket pathname contains NUL"))?;
        let (addr, len) = address(&path)?;
        match lstat(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(st) => {
                if st.st_mode & libc::S_IFMT != libc::S_IFSOCK || st.st_uid != owner {
                    return Err(io::Error::from(io::ErrorKind::AlreadyExists));
                }
                let probe = unix_socket()?;
                let refused = sys(unsafe { libc::syscall(libc::SYS_connect, probe.0, &addr as *const sockaddr_un, len) })
                    .err().is_some_and(|e| e.raw_os_error() == Some(libc::ECONNREFUSED));
                if !refused { return Err(io::Error::from(io::ErrorKind::AddrInUse)); }
                unlink(&path)?;
            }
        }
        let listener = unix_socket()?;
        sys(unsafe { libc::syscall(libc::SYS_bind, listener.0, &addr as *const sockaddr_un, len) })?;
        let st = match lstat(&path) {
            Ok(st) => st,
            Err(e) => { let _ = unlink(&path); return Err(e); }
        };
        let server = Self {
            listener, path, bound: (st.st_dev, st.st_ino),
            allow: if config.allow_uids.is_empty() { vec![owner] } else { config.allow_uids.clone() },
            slots: (0..SLOTS).map(|_| None).collect(), capability, key: RandomState::new(),
            frame_units, idle_units,
        };
        sys(unsafe { libc::syscall(libc::SYS_fchmodat, libc::AT_FDCWD, server.path.as_ptr(), 0o600) })?;
        sys(unsafe { libc::syscall(libc::SYS_listen, server.listener.0, SLOTS as i32) })?;
        Ok(server)
    }

    pub fn path(&self) -> &Path { Path::new(OsStr::from_bytes(self.path.as_bytes())) }

    /// One bounded service pass at owner caller time `now`.
    pub fn service(&mut self, host: &mut Host, endpoint: &mut Endpoint, now: Instant) {
        self.accept(now);
        for i in 0..SLOTS {
            if self.slots[i].is_some() && !self.service_slot(i, host, endpoint, now) { self.slots[i] = None; }
        }
    }

    fn accept(&mut self, now: Instant) {
        for _ in 0..SLOTS {
            let Ok(fd) = sys(unsafe {
                libc::syscall(libc::SYS_accept4, self.listener.0, std::ptr::null_mut::<sockaddr>(),
                    std::ptr::null_mut::<socklen_t>(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC)
            }) else { return };
            let fd = Fd(fd as i32);
            let (mut cred, mut len): (libc::ucred, socklen_t) = (unsafe { std::mem::zeroed() }, std::mem::size_of::<libc::ucred>() as socklen_t);
            let ok = sys(unsafe {
                libc::syscall(libc::SYS_getsockopt, fd.0, libc::SOL_SOCKET, libc::SO_PEERCRED,
                    &mut cred as *mut libc::ucred, &mut len as *mut socklen_t)
            }).is_ok() && len as usize == std::mem::size_of::<libc::ucred>();
            if !ok { continue; }
            if !self.allow.contains(&cred.uid) { refuse(&fd, Status::Unauthorized); continue; }
            let sndbuf = MAX_RESPONSE_FRAME as c_int;
            if sys(unsafe {
                libc::syscall(libc::SYS_setsockopt, fd.0, libc::SOL_SOCKET, libc::SO_SNDBUF,
                    &sndbuf as *const c_int, std::mem::size_of::<c_int>() as socklen_t)
            }).is_err() { continue; }
            let Some(free) = self.slots.iter().position(Option::is_none) else { refuse(&fd, Status::Busy); continue; };
            self.slots[free] = Some(Slot {
                fd, input: [0; MAX_REQUEST_FRAME], filled: 0, output: Vec::new(), written: 0,
                close_after: false, deadline: now.saturating_add(self.idle_units),
            });
        }
    }

    fn service_slot(&mut self, idx: usize, host: &mut Host, endpoint: &mut Endpoint, now: Instant) -> bool {
        let (frame_units, idle_units) = (self.frame_units, self.idle_units);
        let slot = self.slots[idx].as_mut().unwrap();
        if slot.written < slot.output.len() {
            match send(&slot.fd, &slot.output[slot.written..]) {
                Ok(n) => slot.written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return false,
            }
            if slot.written < slot.output.len() { return now < slot.deadline; }
            if slot.close_after { return false; }
            slot.output.clear(); slot.written = 0; slot.deadline = now.saturating_add(idle_units);
            return true;
        }
        let want = if slot.filled < LENGTH_PREFIX { LENGTH_PREFIX } else { LENGTH_PREFIX + body_len(&slot.input) };
        let was_empty = slot.filled == 0;
        match sys(unsafe {
            libc::syscall(libc::SYS_recvfrom, slot.fd.0, slot.input[slot.filled..want].as_mut_ptr(),
                want - slot.filled, libc::MSG_DONTWAIT, std::ptr::null_mut::<sockaddr>(), std::ptr::null_mut::<socklen_t>())
        }) {
            Ok(0) => return false,
            Ok(n) => slot.filled += n as usize,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return now < slot.deadline,
            Err(_) => return false,
        }
        if was_empty { slot.deadline = now.saturating_add(frame_units); }
        if slot.filled == LENGTH_PREFIX && body_len(&slot.input) > MAX_REQUEST_BODY {
            self.reply(idx, now, Status::Oversized, "", true); return true;
        }
        let slot = self.slots[idx].as_mut().unwrap();
        if slot.filled < LENGTH_PREFIX || slot.filled < LENGTH_PREFIX + body_len(&slot.input) { return now < slot.deadline; }
        let mut body = [0u8; MAX_REQUEST_BODY];
        let len = slot.filled - LENGTH_PREFIX;
        body[..len].copy_from_slice(&slot.input[LENGTH_PREFIX..slot.filled]);
        slot.filled = 0;
        match protocol::decode_request(&body[..len]).and_then(|req| self.dispatch(host, endpoint, now, req)) {
            Ok(text) => self.reply(idx, now, Status::Ok, &text, false),
            Err(status) => self.reply(idx, now, status, "", false),
        }
        true
    }

    fn reply(&mut self, idx: usize, now: Instant, status: Status, body: &str, close_after: bool) {
        let slot = self.slots[idx].as_mut().unwrap();
        protocol::encode_response(&mut slot.output, status, body);
        (slot.written, slot.close_after, slot.deadline) = (0, close_after, now.saturating_add(self.frame_units));
    }

    fn token(&self, value: impl Hash) -> u64 { self.key.hash_one(value) }

    fn find<T: Copy>(&self, iter: impl Iterator<Item = (T, u64)>, token: u64) -> Result<T, Status> {
        let mut found = None;
        for (obj, t) in iter {
            if t == token { if found.is_some() { return Err(Status::Ambiguous); } found = Some(obj); }
        }
        found.ok_or(Status::Stale)
    }

    fn find_route(&self, host: &Host, token: u64) -> Result<path::RouteId, Status> {
        self.find(host.admin_routes(&self.capability).map_err(status_of)?.map(|r| (r.route, self.token(r.route))), token)
    }

    fn find_path(&self, host: &Host, token: u64) -> Result<path::PathId, Status> {
        self.find(host.admin_paths(&self.capability).map_err(status_of)?.map(|p| (p.snapshot.path(), self.token(p.snapshot.path()))), token)
    }

    fn write_route(&self, out: &mut String, r: path::RouteAdministration) {
        let d = r.definition;
        let src = disp(|f| match d.source { Some(s) => write!(f, "{}/{}", s.network(), s.length()), None => f.write_str("-") });
        let nh = disp(|f| match d.next_hop {
            path::NextHop::OnLink => f.write_str("on-link"),
            path::NextHop::Gateway(a) => write!(f, "gateway:{}", a.address()),
            path::NextHop::Forwarder(id) => write!(f, "forwarder:{}", id.0),
        });
        let _ = writeln!(out, "route token={:016x} generation={} destination={}/{} source={src} dscp={} link={:016x} next_hop={nh} metric={} disabled={} estimate={}",
            self.token(r.route), r.generation, d.destination.network(), d.destination.length(),
            Opt(d.dscp.map(|d| d.value())), self.token(d.link), d.metric, u8::from(r.policy.discovery_disabled), Opt(r.policy.estimate));
    }

    fn format_routes(&self, host: &Host, cursor: usize) -> Result<String, Status> {
        let iter = host.admin_routes(&self.capability).map_err(status_of)?;
        paginate(iter, cursor, |out, r| self.write_route(out, r))
    }

    fn format_route(&self, host: &Host, token: u64) -> Result<String, Status> {
        let mut found = None;
        for r in host.admin_routes(&self.capability).map_err(status_of)? {
            if self.token(r.route) == token {
                if found.is_some() { return Err(Status::Ambiguous); }
                found = Some(r);
            }
        }
        let r = found.ok_or(Status::Stale)?;
        let mut out = String::new();
        self.write_route(&mut out, r);
        if out.len() > MAX_OK_BODY { return Err(Status::Capacity); }
        Ok(out)
    }

    fn write_path(&self, out: &mut String, host: &Host, endpoint: &Endpoint, a: path::PathAdministration) {
        let (s, key) = (a.snapshot, a.snapshot.key());
        let clients = host.admin_clients(&self.capability, endpoint, s.path()).map_or(0, Iterator::count);
        let nh = disp(|f| match key.next_hop() {
            path::ResolvedNextHop::Address(a) => write!(f, "{}", a.address()),
            path::ResolvedNextHop::Forwarder(id) => write!(f, "forwarder:{}", id.0),
        });
        let rp = disp(|f| match a.route_policy { Some(p) => write!(f, "{}/{}", u8::from(p.discovery_disabled), Opt(p.estimate)), None => f.write_str("-") });
        let est = disp(|f| match a.effective.estimate { Some(e) => write!(f, "{}:{}", e.value, source_name(e.source)), None => f.write_str("-") });
        let acc = disp(|f| match a.accepted { Some(e) => write!(f, "{}:{}", e.value, provenance_name(e.provenance)), None => f.write_str("-") });
        let _ = writeln!(out,
            "path token={:016x} generation={} version={} valid={} route={:016x} source={} destination={} forwarding={} next_hop={nh} dscp={} pins={} disabled={} estimate={} route_policy={rp} effective_disabled={} administrative_estimate={est} accepted={acc} first_hop={} learned={} restriction={} budget={} retry_not_before={} negative_revision={} discovery_revision={} clients={}",
            self.token(s.path()), a.generation, s.version(), u8::from(s.status() == PathStatus::Valid),
            self.token(key.route()), key.source_address().address(), key.destination().address(), key.forwarding_destination().address(),
            key.dscp().value(), u32::try_from(a.pins).unwrap_or(u32::MAX), u8::from(a.policy.discovery_disabled), Opt(a.policy.estimate),
            a.effective.discovery_disabled.map_or("-", source_name), s.first_hop_mtu(), Opt(s.learned_mtu()),
            Opt(s.administrative_restriction()), Opt(s.ip_packet_budget().ok()), s.retry_not_before(),
            s.negative_revision(), s.discovery_revision(), u16::try_from(clients).unwrap_or(u16::MAX));
    }

    fn format_paths(&self, host: &Host, endpoint: &Endpoint, cursor: usize) -> Result<String, Status> {
        let iter = host.admin_paths(&self.capability).map_err(status_of)?;
        paginate(iter, cursor, |out, a| self.write_path(out, host, endpoint, a))
    }

    fn format_path(&self, host: &Host, endpoint: &Endpoint, token: u64) -> Result<String, Status> {
        let mut found = None;
        for a in host.admin_paths(&self.capability).map_err(status_of)? {
            if self.token(a.snapshot.path()) == token {
                if found.is_some() { return Err(Status::Ambiguous); }
                found = Some(a);
            }
        }
        let a = found.ok_or(Status::Stale)?;
        let mut out = String::new();
        self.write_path(&mut out, host, endpoint, a);
        if out.len() > MAX_OK_BODY { return Err(Status::Capacity); }
        Ok(out)
    }

    fn format_clients(&self, host: &Host, endpoint: &Endpoint, path: path::PathId, cursor: usize) -> Result<String, Status> {
        let iter = host.admin_clients(&self.capability, endpoint, path).map_err(status_of)?;
        paginate(iter, cursor, |out, r| {
            let (kind, id) = match r.client {
                AdminClient::Tcp(c) => ("tcp", self.token(format!("{c:?}"))),
                AdminClient::Udp(f) => ("udp", self.token(format!("{f:?}"))),
                AdminClient::OutputLease(a) => ("outputlease", self.token(format!("{a:?}"))),
                AdminClient::Adjunct => ("adjunct", 0),
                AdminClient::Echo { queued } => ("echo", queued as u64),
            };
            let transport = disp(|f| match r.transport {
                Some(t) => write!(f, "peer_mss:{},user_mss:{},local_mss:{},allocation:{},payload_limit:{},destination_mtu:{},effective_mss:{}",
                    t.peer_mss, Opt(t.user_mss), t.local_mss, u32::try_from(t.allocation).unwrap_or(u32::MAX),
                    t.send_ip_payload_limit, Opt(t.destination_mtu), u32::try_from(t.effective_mss).unwrap_or(u32::MAX)),
                None => f.write_str("-"),
            });
            let search = disp(|f| match r.search {
                None => f.write_str("-"),
                Some(AdministrativeSearch::Pending { target, deferred }) => write!(f, "pending:{target}:{}", match deferred {
                    None => "-", Some(AdministrativeDeferral::Hold) => "hold", Some(AdministrativeDeferral::Cooldown) => "cooldown",
                    Some(AdministrativeDeferral::LossRecovery) => "loss-recovery", Some(AdministrativeDeferral::DataOrWindow) => "data-or-window",
                    Some(AdministrativeDeferral::DiscoveryDisabled) => "discovery-disabled",
                }),
                Some(AdministrativeSearch::Attempted { target, size, clipped }) => write!(f, "attempted:{target}:{size}:{}", match clipped {
                    None => "-", Some(AdministrativeClip::SearchHigh) => "search-high",
                    Some(AdministrativeClip::Transport) => "transport", Some(AdministrativeClip::SearchLow) => "search-low",
                }),
            });
            let _ = writeln!(out, "client kind={kind} id={id:016x} usable={} transport={transport} search={search}", Opt(r.usable_ip_packet));
        })
    }

    fn dispatch(&mut self, host: &mut Host, endpoint: &mut Endpoint, now: Instant, req: Request) -> Result<String, Status> {
        let cap = self.capability.clone();
        match req {
            Request::QueryRoutes => self.format_routes(host, 0),
            Request::QueryRoutesPage { cursor } => self.format_routes(host, cursor),
            Request::QueryRoute { route } => self.format_route(host, route),
            Request::QueryPaths => self.format_paths(host, endpoint, 0),
            Request::QueryPathsPage { cursor } => self.format_paths(host, endpoint, cursor),
            Request::QueryPath { path } => self.format_path(host, endpoint, path),
            Request::QueryClients { path } => { let id = self.find_path(host, path)?; self.format_clients(host, endpoint, id, 0) }
            Request::QueryClientsPage { path, cursor } => { let id = self.find_path(host, path)?; self.format_clients(host, endpoint, id, cursor) }
            Request::SelectRoute { network, length } => {
                let prefix = path::IpPrefix::new(network, length).map_err(|_| Status::Invalid)?;
                let route = host.admin_select_route(&cap, prefix).map_err(status_of)?;
                Ok(format!("route token={:016x}\n", self.token(route)))
            }
            Request::SetRoutePolicy { route, expected, policy } => {
                let id = self.find_route(host, route)?;
                self.apply(host, endpoint, now, AdminTarget::Route(id), expected, policy)
            }
            Request::SetPathPolicy { path, expected, policy } => {
                let id = self.find_path(host, path)?;
                self.apply(host, endpoint, now, AdminTarget::Path(id), expected, policy)
            }
            Request::GetPlateaus => {
                let vals: Vec<String> = host.admin_ipv4_plateaus(&cap).map_err(status_of)?.as_slice().iter().map(u32::to_string).collect();
                Ok(format!("plateaus={}\n", vals.join(",")))
            }
            Request::SetPlateaus(values) => {
                let table = path::Ipv4Plateaus::new(&values).map_err(|_| Status::Invalid)?;
                host.admin_set_ipv4_plateaus(&cap, endpoint, table).map_err(status_of)?;
                Ok("applied plateaus\n".into())
            }
            Request::GetAging => Ok(match host.admin_search_aging(&cap).map_err(status_of)? {
                None => "aging=creation-policy\n".into(),
                Some(SearchAging::Infinity) => "aging=infinity\n".into(),
                Some(SearchAging::Seconds(s)) => format!("aging={s}\n"),
            }),
            Request::SetAging(aging) => {
                let aging = match aging { Aging::Seconds(s) => SearchAging::Seconds(s), Aging::Infinity => SearchAging::Infinity };
                host.admin_set_search_aging(&cap, endpoint, now, aging).map_err(status_of)?;
                Ok("applied aging\n".into())
            }
        }
    }

    fn apply(&self, host: &mut Host, endpoint: &mut Endpoint, now: Instant, target: AdminTarget, expected: u64, p: Policy) -> Result<String, Status> {
        let change = AdminChange { target, expected, policy: AdminPolicy { discovery_disabled: p.discovery_disabled, estimate: p.estimate } };
        let cand = host.admin_validate(&self.capability, now, change).map_err(status_of)?;
        let affected = host.admin_affected(&self.capability, &cand).map_err(status_of)?.count();
        let generation = host.admin_apply(&self.capability, endpoint, cand).map_err(status_of)?;
        Ok(format!("applied generation={generation} affected_paths={}\n", u32::try_from(affected).unwrap_or(u32::MAX)))
    }
}

fn paginate<T>(
    iter: impl Iterator<Item = T>,
    cursor: usize,
    mut format: impl FnMut(&mut String, T),
) -> Result<String, Status> {
    let mut out = String::new();
    let mut line = String::new();
    let mut iter = iter.enumerate().skip(cursor).peekable();
    while let Some((idx, item)) = iter.next() {
        line.clear();
        format(&mut line, item);
        let next_trailer = if iter.peek().is_some() {
            6 + (idx + 1).checked_ilog10().unwrap_or(0) as usize + 1
        } else {
            0
        };
        if out.len() + line.len() + next_trailer > MAX_OK_BODY {
            if out.is_empty() { return Err(Status::Capacity); }
            let _ = writeln!(out, "next {idx}");
            return Ok(out);
        }
        out.push_str(&line);
    }
    Ok(out)
}

fn refuse(fd: &Fd, status: Status) {
    let mut reply = Vec::with_capacity(32);
    protocol::encode_response(&mut reply, status, "");
    let _ = send(fd, &reply);
}

fn send(fd: &Fd, bytes: &[u8]) -> io::Result<usize> {
    sys(unsafe {
        libc::syscall(libc::SYS_sendto, fd.0, bytes.as_ptr(), bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL, std::ptr::null::<sockaddr>(), 0)
    }).map(|n| n as usize)
}
