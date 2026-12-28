// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#[path = "runtime_backend.rs"]
mod backend;
#[path = "runtime_egress.rs"]
mod egress;
#[path = "runtime_fast_open.rs"]
mod fast_open;
#[path = "runtime_output.rs"]
mod output;
#[path = "runtime_pending.rs"]
mod pending;
#[path = "runtime_ports.rs"]
mod ports;
#[path = "runtime_send.rs"]
mod send;
#[path = "runtime_timestamping.rs"]
mod timestamps;
use crate::socket_options::{Linger, effective_notsent_lowat};
use crate::*;
use ntcp::{
    AddressValidation, CloseReason, ConnectionId, Endpoint, EndpointConfig, EndpointError, Error,
    Event, ListenerId, State,
};
use ntcp_io::{PacketIo, TxOutcome};
use ntcp_io_tun::Tun;
use send::LogicalSend;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU8,
    sync::mpsc::{self, Receiver, SyncSender},
    time::Instant,
};
use timestamps::{ClockPair, Completion, KeptPackets, TimestampState};

/// The requests that may be on their way to the runtime, and those of one kind that may
/// wait in it because their socket's output is reserved. See `Owner::wait_limit` for calls
/// that wait for their socket.
pub const REQUESTS: usize = 512;
pub const BYTES: usize = 65536;
pub(crate) const BUDGET: usize = 32;
const RMEM_MAX: u32 = 4 << 20;
const WMEM_MAX: u32 = 4 << 20;
const TCP_RMEM_TO_WIN_SCALE: u32 = 8;
const TCP_DEFAULT_SCALING_RATIO: usize = 1 << (TCP_RMEM_TO_WIN_SCALE - 1);
const CHANGE_LOG: usize = 4096;
/// The largest frame, which is also enough for BYTES.
const COPY_BYTES: usize = 65535 + 14;

fn socket_buffer_value(name: i32, value: i32) -> usize {
    let (cap, min) = if name == SO_SNDBUF { (WMEM_MAX, 4608) } else { (RMEM_MAX, 2304) };
    ((value as u32).min(cap) as usize * 2).max(min)
}
fn buffer_size_from_memory(name: i32, memory: usize) -> usize {
    if name == SO_SNDBUF { memory } else { (memory * TCP_DEFAULT_SCALING_RATIO) >> TCP_RMEM_TO_WIN_SCALE }
}
fn buffer_memory_from_size(name: i32, size: usize) -> usize {
    if name == SO_SNDBUF { size } else { (size << TCP_RMEM_TO_WIN_SCALE) / TCP_DEFAULT_SCALING_RATIO }
}
fn socket_buffer_size(name: i32, value: i32) -> usize {
    buffer_size_from_memory(name, socket_buffer_value(name, value))
}

#[derive(Clone)]
pub enum Op {
    New(i32),
    NewDomain(i32, i32),
    Wait(Box<Op>, Option<std::time::Duration>),
    /// Ends the request of this caller early. See `waiter`.
    Withdraw(std::sync::Arc<Waiter>),
    /// Succeeds when the socket is ready for one of these events.
    Await(i32),
    FinishConnect,
    SetFastOpenClientEnabled(bool),
    SetFastOpenClientDefaultPolicy(FastOpenClientPolicy),
    SetFastOpenClientPolicy(Option<(SocketAddr, FastOpenClientPolicy)>),
    SetFastOpenReceiveAuthority(Option<u64>),
    SetFastOpenServerCookie(Option<(SocketAddr, FastOpenCookie)>),
    SetListenerFastOpenEarlyDataPolicy(ntcp::FastOpenEarlyDataPolicy),
    SetDestinationRoute(IpAddr, Option<ntcp::RoutePolicy>),
    Bind(SocketAddr),
    Listen(i32),
    Accept(i32),
    Connect(SocketAddr),
    /// What the limit knows.
    #[cfg(test)]
    Charged,
    /// For tests, as `Peek`: the reply has the octets.
    Read(usize),
    ReadTo(usize, i32, Vec<(usize, usize)>, Vec<Beside>),
    /// Fails with EAGAIN as long as a read would.
    Readable,
    #[cfg_attr(not(test), allow(dead_code))]
    Peek(usize),
    /// Copies unread octets into this pipe, which must not block.
    Stage(i32, usize),
    /// Takes the delivered prefix from the stream and gives the turn to the next reader.
    Skip(usize, Arc<Input>),
    /// Empties this pipe, which must not block.
    Discard(i32),
    SetTimeout(bool, u64),
    GetTimeout(bool),
    #[cfg(test)]
    Write(Vec<u8>),
    #[cfg(test)]
    WriteFlags(Vec<u8>, i32),
    Send(Vec<(usize, usize)>, i32),
    SendTo(Vec<(usize, usize)>, i32, Option<SocketAddr>, Option<u32>),
    Transfer { source: i32, staging: [i32; 2], offset: Option<usize>, count: usize, flags: i32 },
    UrgentRemaining,
    RxTimestamp(usize),
    ErrorQueueTo(usize),
    Transport(i32),
    TransportPrefix(i32, usize),
    Close,
    Shutdown(i32),
    Flags(i32, i32),
    Set(i32, i32, i32),
    SetLinger(i32, i32),
    GetLinger,
    #[cfg(feature = "tfo-linux-cookie")]
    SetFastOpenKey(LinuxSipHash24Key),
    Get(i32, i32),
    GetErrorTo(usize, usize, u32),
    Name(bool),
    Ready,
    ReadyChanges(u64, Vec<u64>),
    Available,
    Inq(usize),
    RxIpv6Control,
}
#[derive(Default, Debug)]
pub struct Reply {
    pub value: i32,
    pub timeout_us: u64,
    pub readiness_generations: [u64; 5],
    pub ready: Vec<(u64, i32, [u64; 5])>,
    pub bytes: Vec<u8>,
    pub addr: Option<SocketAddr>,
}
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct MonotonicTime(Instant);

#[cfg(not(test))]
impl MonotonicTime {
    #[inline(always)]
    fn real_now() -> Self { Self(Instant::now()) }
    #[inline(always)]
    fn checked_add(self, d: std::time::Duration) -> Option<Self> { self.0.checked_add(d).map(Self) }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum MonotonicTime {
    Real(Instant),
    Virtual(u64),
}

#[cfg(test)]
impl MonotonicTime {
    pub(super) fn real_now() -> Self { Self::Real(Instant::now()) }
    pub(super) fn checked_add(self, d: std::time::Duration) -> Option<Self> {
        match self {
            Self::Real(t) => t.checked_add(d).map(Self::Real),
            Self::Virtual(ns) => u64::try_from(d.as_nanos()).ok().and_then(|add| ns.checked_add(add)).map(Self::Virtual),
        }
    }
}

#[cfg(test)]
pub(crate) struct VirtualClocks {
    monotonic_ns: std::sync::atomic::AtomicU64,
    transport_us: std::sync::atomic::AtomicU64,
    transport_suspended_us: std::sync::atomic::AtomicU64,
    realtime_ns: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
#[allow(dead_code)]
impl VirtualClocks {
    pub(crate) fn new(monotonic_ns: u64, transport_us: u64, realtime_ns: u64) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            monotonic_ns: std::sync::atomic::AtomicU64::new(monotonic_ns),
            transport_us: std::sync::atomic::AtomicU64::new(transport_us),
            transport_suspended_us: std::sync::atomic::AtomicU64::new(0),
            realtime_ns: std::sync::atomic::AtomicU64::new(realtime_ns),
        })
    }
    pub(crate) fn default_virtual() -> std::sync::Arc<Self> {
        Self::new(1_000_000_000, 1_000, 1_700_000_000_000_000_000)
    }
    pub(crate) fn monotonic_ns(&self) -> u64 { self.monotonic_ns.load(Ordering::SeqCst) }
    pub(super) fn monotonic_now(&self) -> MonotonicTime { MonotonicTime::Virtual(self.monotonic_ns()) }
    pub(crate) fn advance_monotonic(&self, d: std::time::Duration) {
        let add = u64::try_from(d.as_nanos()).expect("duration fits u64 ns");
        self.monotonic_ns.fetch_add(add, Ordering::SeqCst);
    }
    pub(crate) fn advance_monotonic_us(&self, us: u64) {
        self.monotonic_ns.fetch_add(us.checked_mul(1_000).expect("monotonic overflow"), Ordering::SeqCst);
    }
    pub(crate) fn transport_us(&self) -> u64 { self.transport_us.load(Ordering::SeqCst) }
    pub(crate) fn set_transport_us(&self, us: u64) { self.transport_us.store(us, Ordering::SeqCst); }
    pub(crate) fn advance_transport_us(&self, us: u64) { self.transport_us.fetch_add(us, Ordering::SeqCst); }
    pub(crate) fn suspend_transport_us(&self, us: u64) {
        self.transport_us.fetch_add(us, Ordering::SeqCst);
        self.transport_suspended_us.fetch_add(us, Ordering::SeqCst);
    }
    pub(crate) fn sample_transport(&self) -> (u64, u64) {
        let suspended = self.transport_suspended_us.swap(0, Ordering::SeqCst);
        let ticks = self.transport_us.load(Ordering::SeqCst);
        (ticks, suspended)
    }
    pub(crate) fn realtime_ns(&self) -> u64 { self.realtime_ns.load(Ordering::SeqCst) }
    pub(crate) fn set_realtime_ns(&self, ns: u64) { self.realtime_ns.store(ns, Ordering::SeqCst); }
    pub(crate) fn advance_realtime_ns(&self, ns: u64) { self.realtime_ns.fetch_add(ns, Ordering::SeqCst); }
    pub(crate) fn jump_realtime_ns(&self, delta_ns: i64) {
        let cur = self.realtime_ns.load(Ordering::SeqCst);
        let next = if delta_ns >= 0 {
            cur.checked_add(delta_ns as u64).expect("realtime overflow")
        } else {
            cur.checked_sub(delta_ns.unsigned_abs()).expect("realtime underflow")
        };
        self.realtime_ns.store(next, Ordering::SeqCst);
    }
    pub(crate) fn advance_all_us(&self, us: u64) {
        let ns = us.checked_mul(1_000).expect("ns overflow");
        self.monotonic_ns.fetch_add(ns, Ordering::SeqCst);
        self.transport_us.fetch_add(us, Ordering::SeqCst);
        self.realtime_ns.fetch_add(ns, Ordering::SeqCst);
    }
}

struct Request {
    id: u64,
    op: Op,
    reply: SyncSender<Result<Reply>>,
    deadline: Option<MonotonicTime>,
    send: Option<LogicalSend>,
    closing: Option<(ConnectionId, LingerWait)>,
    /// Wakes a caller that sleeps in `Runtime::wait`. After `reply`, which must be gone by then.
    waiter: Option<Answer>,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum LingerWait {
    Off,
    Until(MonotonicTime),
    Unbounded,
}
impl LingerWait {
    fn new(linger: Linger, now: MonotonicTime) -> Self {
        match linger.seconds {
            _ if !linger.on || linger.aborts() => Self::Off,
            Some(s) => now.checked_add(std::time::Duration::from_secs(s.into())).map_or(Self::Unbounded, Self::Until),
            None => Self::Unbounded,
        }
    }
    fn waiting(self, now: MonotonicTime) -> bool {
        match self { Self::Off => false, Self::Until(d) => now < d, Self::Unbounded => true }
    }
}
pub struct Runtime {
    tx: SyncSender<Request>,
    pub family: i32,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    #[cfg(test)]
    virtual_clocks: Option<std::sync::Arc<VirtualClocks>>,
}
impl Runtime {
    #[cfg(test)]
    pub(crate) fn in_memory_test() -> Self {
        let (tx, rx) = mpsc::sync_channel::<Request>(REQUESTS);
        std::thread::spawn(move || {
            set_internal(true);
            let local = Ipv4Addr::new(10, 73, 0, 2);
            let mut owner = Owner::with_config(local, (Ipv4Addr::new(10, 73, 0, 1), 24), [2; 32], None, SocketConfig::new("test", local, 128 << 20).tcp).unwrap();
            #[cfg(feature = "tfo-linux-cookie")]
            owner.external_fast_open_keys.push(crate::ConfiguredFastOpenKey {
                key: LinuxSipHash24Key::new([0xab; 16]),
                lease: ntcp::FastOpenKeyLease::for_lifetime(0, Default::default(), owner.defaults.connection.timebase, false).unwrap(),
            });
            while let Ok(request) = rx.recv() {
                let result = owner.execute(request.id, request.op);
                owner.announce();
                let _ = request.reply.send(result);
            }
        });
        Self { tx, family: AF_INET, stop: Default::default(), worker: Mutex::new(None), virtual_clocks: None }
    }

    pub fn start(config: SocketConfig) -> Result<Self> {
        config.validate().map_err(|_| EINVAL)?;
        let factory = crate::PACKET_IO_FACTORY.lock().map_err(|_| EIO)?.take();
        Self::spawn(std::panic::AssertUnwindSafe(move || {
            let mut owner = if let Some(factory) = factory {
                Owner::external_backends(&config, factory().map_err(|e| e.raw_os_error().unwrap_or(EIO))?)
            } else {
                match config.io.backend {
                    Backend::Tun => Owner::new(&config),
                    Backend::AfPacket => Owner::af_packet(&config),
                }
            }?;
            owner.start_control(config.control.as_ref())?;
            Ok(owner)
        }))
    }
    fn spawn(start: impl FnOnce() -> Result<Owner> + Send + 'static + std::panic::UnwindSafe) -> Result<Self> {
        let (tx, rx) = mpsc::sync_channel(REQUESTS);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopping = stop.clone();
        let spawned = std::thread::Builder::new()
            .name("ntcp-socket".into())
            .spawn(move || {
                set_internal(true);
                let _ = std::panic::catch_unwind(|| match start() {
                    Ok(mut owner) => {
                        let _ = ready_tx.send(Ok(crate::ip::family(owner.local)));
                        owner.run(rx, &stopping);
                    }
                    Err(e) => { let _ = ready_tx.send(Err(e)); }
                });
                crate::bell::ring_all();
            });
        let worker = spawned.map_err(|_| EAGAIN)?;
        let family = match ready_rx.recv().unwrap_or(Err(EIO)) {
            Ok(f) => f,
            Err(e) => { let _ = worker.join(); return Err(e); }
        };
        Ok(Self {
            tx, family, stop, worker: Mutex::new(Some(worker)),
            #[cfg(test)] virtual_clocks: None,
        })
    }
    #[inline(always)]
    fn monotonic_now(&self) -> MonotonicTime {
        #[cfg(test)]
        if let Some(vc) = &self.virtual_clocks { return vc.monotonic_now(); }
        MonotonicTime::real_now()
    }
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut w) = self.worker.lock() && let Some(w) = w.take() { let _ = w.join(); }
    }
    pub fn call(&self, id: u64, op: Op) -> Result<Reply> {
        if matches!(op, Op::Close) {
            loop {
                match self.call_once(id, Op::Close) {
                    Err(EAGAIN | ENOBUFS) => std::thread::sleep(std::time::Duration::from_millis(1)),
                    result => return result,
                }
            }
        }
        self.call_once(id, op)
    }
    fn call_once(&self, id: u64, op: Op) -> Result<Reply> {
        self.submit(id, op, None)?.recv().unwrap_or(Err(EIO))
    }
    /// Lets the calling thread wait for its socket, until `left` is over or a signal ends the call.
    pub fn wait(&self, id: u64, op: Op, left: Option<std::time::Duration>) -> Result<Reply> {
        let send = matches!(op, Op::Send(..) | Op::SendTo(..));
        let waiter = std::sync::Arc::new(Waiter::default());
        let answer = self.submit(id, Op::Wait(Box::new(op), left), Some(waiter.answer()))?;
        if !waiter.sleep(left.is_some(), send) {
            // This fails only when the loop is over, and then it has let go of every request.
            let _ = self.submit(id, Op::Withdraw(waiter), None);
        }
        answer.recv().unwrap_or(Err(EIO))
    }
    pub(crate) fn submit(&self, id: u64, op: Op, waiter: Option<Answer>) -> Result<Receiver<Result<Reply>>> {
        if self.stop.load(Ordering::Acquire) { return Err(ECANCELED); }
        let (reply, rx) = mpsc::sync_channel(1);
        let deadline = if let Op::Wait(_, Some(d)) = &op { self.monotonic_now().checked_add(*d) } else { None };
        let request = Request { id, op, reply, deadline, send: None, closing: None, waiter };
        // Waits for room, which each pass of the loop makes. EAGAIN would say something about
        // the socket that nobody has looked at.
        self.tx.send(request).map_err(|_| EIO)?;
        Ok(rx)
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        self.stop();
    }
}
pub fn signal(fd: i32) {
    let one = 1u64;
    unsafe { syscall(SYS_write, fd, &one, 8); }
}
fn clock_failure(error: ntcp_clock::TransportError) -> i32 {
    eprintln!("ntcp: transport clock failed ({error})");
    EIO
}
fn engine(e: EndpointError) -> i32 {
    match e {
        EndpointError::AddressInUse => EADDRINUSE,
        EndpointError::LimitReached => ENOBUFS,
        EndpointError::InvalidHandle => EBADF,
        EndpointError::Connection(Error::WouldBlock) => EAGAIN,
        EndpointError::Connection(Error::NoMemory) => ENOMEM,
        EndpointError::Connection(Error::InvalidState) => ENOTCONN,
        _ => EINVAL,
    }
}
fn host_error(error: ntcp_host::Error) -> i32 {
    use ntcp_host::{Error as H, path::Error as P};
    match error {
        H::Endpoint(EndpointError::OutputReserved) => EAGAIN,
        H::Endpoint(e) => engine(e),
        H::Entropy => EAGAIN,
        H::Allocation | H::Path(P::Allocation) => ENOMEM,
        H::Capacity | H::Path(P::Capacity | P::Exhausted) => ENOBUFS,
        H::Path(P::NoRoute) => ENETUNREACH,
        H::Path(P::SourceNotOwned) => EADDRNOTAVAIL,
        H::InvalidContext | H::Obsolete | H::StaleRoute
        | H::Path(P::ForeignContext | P::StaleHandle | P::Invalidated | P::SelectionChanged | P::StaleGeneration) => ESTALE,
        H::Unsupported => EOPNOTSUPP,
        H::Unauthorized => EPERM,
        H::Codec(_) | H::Path(P::InvalidArgument | P::Duplicate | P::Ambiguous) => EINVAL,
    }
}
fn managed_error(error: ntcp::ManagedError<ntcp_host::Error>) -> i32 { host_error(error.into()) }

#[derive(Clone, Copy)]
enum Handle { Fresh, Listener(ListenerId), Connection(ConnectionId) }

struct Socket {
    domain: i32,
    v6only: bool,
    bound_addr: Option<SocketAddr>,
    ipv6_tclass: u8,
    ipv6_discover: i32,
    ttl: Option<u8>,
    ipv6_unicast_hops: Option<u8>,
    recv_tclass: bool,
    recv_pktinfo: bool,
    send_capacity: usize,
    receive_capacity: usize,
    send_locked: bool,
    receive_locked: bool,
    handle: Handle,
    terminal_transport: Option<Result<ntcp::TransportInfo>>,
    local: Option<SocketAddr>,
    binding: ports::Binding,
    flags: i32,
    reuse: bool,
    freebind: bool,
    nodelay: bool,
    cork: bool,
    inq: bool,
    notsent_lowat: u32,
    user_mss: Option<u16>,
    mark: u32,
    linger: Linger,
    send_batch: Option<send::SendBatch>,
    fast_open_limit: i32,
    fast_open_cookie_policy: Option<FastOpenCookiePolicy>,
    fast_open_key_lease: Option<ntcp::FastOpenKeyLease>,
    fast_open_connect: bool,
    receive_authority: Option<ntcp::ListenerId>,
    server_cookie: Option<(SocketAddr, FastOpenCookie)>,
    client_policy: Option<(SocketAddr, FastOpenClientPolicy)>,
    deferred_client_policy: Option<FastOpenClientPolicy>,
    deferred_peer: Option<SocketAddr>,
    zone: Option<address_policy::Zone>,
    readiness: i32,
    readiness_generations: [u64; 5],
    published: [u64; 5],
    in_changed: bool,
    keepalive: bool,
    idle: i32,
    interval: i32,
    probes: i32,
    error: i32,
    soft_error: i32,
    connected: bool,
    connect_pending: bool,
    peer_fin: bool,
    acceptable: bool,
    write_shutdown: bool,
    read_shutdown: bool,
    receive_timeout_us: u64,
    send_timeout_us: u64,
    user_timeout_ms: i32,
    syn_retries: Option<NonZeroU8>,
    tos: u8,
    discover: i32,
    zerocopy: bool,
    zc_next: u32,
    zc_reserved: usize,
    zc_leases: VecDeque<crate::zerocopy::Pending>,
    completions: VecDeque<Completion>,
    timestamps: TimestampState,
    completion_charge: usize,
    timestamp_charged: usize,
}
impl Socket {
    fn server_cookie_for(&self, remote: SocketAddr) -> Option<FastOpenCookie> {
        self.server_cookie.and_then(|(p, c)| (p == remote).then_some(c))
    }
    fn client_policy_for(&self, remote: SocketAddr, default: FastOpenClientPolicy) -> FastOpenClientPolicy {
        self.deferred_client_policy
            .or_else(|| self.client_policy.and_then(|(p, pol)| (p == remote).then_some(pol)))
            .unwrap_or(default)
    }
    fn new(flags: i32) -> Self {
        Self {
            domain: AF_INET,
            v6only: false,
            bound_addr: None,
            //= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
            //# The outgoing traffic class is normally set to 0.
            ipv6_tclass: 0,
            ipv6_discover: IP_PMTUDISC_WANT,
            ttl: None,
            ipv6_unicast_hops: None,
            recv_tclass: false,
            recv_pktinfo: false,
            send_capacity: BYTES, receive_capacity: BYTES, send_locked: false, receive_locked: false,
            handle: Handle::Fresh, terminal_transport: None, local: None, binding: ports::Binding::Bound,
            flags, reuse: false, freebind: false, nodelay: false, cork: false, inq: false,
            notsent_lowat: 0, user_mss: None, mark: 0, linger: Linger::DEFAULT, send_batch: None,
            fast_open_limit: 0, fast_open_cookie_policy: None, fast_open_key_lease: None,
            fast_open_connect: false, receive_authority: None, server_cookie: None,
            client_policy: None, deferred_client_policy: None, deferred_peer: None, zone: None,
            readiness: 0, readiness_generations: [0; 5], published: [0; 5], in_changed: false,
            keepalive: false, idle: 7200, interval: 75, probes: 9,
            error: 0, soft_error: 0, connected: false, connect_pending: false, peer_fin: false,
            acceptable: false, write_shutdown: false, read_shutdown: false,
            receive_timeout_us: 0, send_timeout_us: 0, user_timeout_ms: 0, syn_retries: None,
            tos: 0, discover: IP_PMTUDISC_WANT, zerocopy: false, zc_next: 0, zc_reserved: 0,
            zc_leases: VecDeque::new(), completions: VecDeque::new(), timestamps: TimestampState::default(),
            completion_charge: 0, timestamp_charged: 0,
        }
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
    //= reason=The shared socket owner exposes nonterminal connection/passive reports through consumable SO_ERROR and EPOLLERR without routing them into fatal I/O errors; terminal reports retain precedence.
    //# There MUST be a mechanism for reporting soft TCP error conditions to
    //# the application (MUST-47).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
    //= reason=IPv4 core network-error events now reach application-visible notifications; a listening socket's failed child does not make accept return a network error.
    //# SHOULD make the information available to the application (SHLD-25).
    //= https://www.rfc-editor.org/rfc/rfc6633#section-3
    //# TCP MUST silently discard any received ICMP Source Quench messages.
    fn report_network_error(&mut self, error: ntcp::NetworkError) {
        self.soft_error = match error {
            ntcp::NetworkError::SoftUnreachable | ntcp::NetworkError::HardUnreachable => EHOSTUNREACH,
            ntcp::NetworkError::TimeExceeded => ETIMEDOUT,
            ntcp::NetworkError::ParameterProblem => EPROTO,
            ntcp::NetworkError::SourceQuench => return,
        };
        self.readiness_generations[2] = self.readiness_generations[2].wrapping_add(1);
    }
    fn keepalive_config(&self) -> Option<ntcp::KeepaliveConfig> {
        self.keepalive.then_some(ntcp::KeepaliveConfig {
            idle_us: self.idle as u64 * 1_000_000,
            interval_us: self.interval as u64 * 1_000_000,
            probes: self.probes as u32,
            send_garbage: false,
        })
    }
}

fn reclaimed_since(endpoint: &Endpoint, since: u64) -> Option<impl Iterator<Item = ConnectionId> + '_> {
    (since <= endpoint.reclaimed()).then(|| endpoint.reclaimed_since(since)).flatten()
}
fn user_timeout_us(milliseconds: i32) -> Result<Option<u64>> {
    let ms = u64::try_from(milliseconds).map_err(|_| EINVAL)?;
    Ok((ms != 0).then_some(ms * 1000))
}
fn extends_completion(range: (u32, u32), next: u32) -> bool {
    range.1.wrapping_add(1) == next && u64::from(range.1.wrapping_sub(range.0)) + 2 < (1u64 << 32)
}
pub(crate) fn unsupported_option(_reason: &str) -> i32 {
    EOPNOTSUPP
}

type ConnectionOptions = (u8, i32, Option<bool>, SocketAddr, ports::Binding);
#[derive(Clone, Copy)]
struct ChildSocketFlags {
    nodelay: bool,
    cork: bool,
    inq: bool,
    notsent_lowat: u32,
    freebind: bool,
    other_tos: u8,
    other_discover: i32,
    linger: Linger,
    ttl: Option<u8>,
    ipv6_unicast_hops: Option<u8>,
    recv_tclass: bool,
    recv_pktinfo: bool,
    fast_open: bool,
}
type ChildOptionsSnapshot = (u64, u64, u64, ChildSocketFlags);

struct ManagedFastOpenKeys {
    policy: FastOpenCookiePolicy,
    lifetime: ntcp::FastOpenCookieLifetime,
    next_rotation: u64,
    last_error: Option<i32>,
}

struct Owner {
    fast_open_keys: Option<ManagedFastOpenKeys>,
    #[cfg(feature = "tfo-linux-cookie")]
    external_fast_open_keys: Vec<crate::ConfiguredFastOpenKey>,
    fast_open_configured: bool,
    #[cfg(test)]
    fast_open_entropy: Option<VecDeque<Result<[u8; 32]>>>,
    endpoint: Endpoint,
    host: Option<ntcp_host::Host>,
    control: Option<ntcp_path_control::Server>,
    ports: Vec<backend::Port>,
    receive_cursor: usize,
    /// Holds a received frame, or octets on their way between the stack and the program. See `with_copy`.
    copy: Vec<u8>,
    completed: Vec<u8>,
    icmp_packet: Vec<u8>,
    icmp_wire: Vec<u8>,
    ipv4_clock: backend::Ipv4Clock,
    defaults: EndpointConfig,
    socket_policy: crate::SocketPolicy,
    segment_routes: Vec<crate::SegmentRoute>,
    sockets: BTreeMap<u64, Socket>,
    connection_holders: HashMap<ConnectionId, u64>,
    listener_holders: HashMap<ListenerId, u64>,
    changed: Vec<u64>,
    changed_drain: Vec<u64>,
    leased: HashSet<u64>,
    stamping: BTreeSet<u64>,
    tx_chunk_size: Option<usize>,
    /// The sockets whose readiness has changed, and to what.
    change_log: Vec<(u64, i32)>,
    /// The changes that the epolls have been told of.
    announced: u64,
    changes: u64,
    rx_software: usize,
    local: IpAddr,
    clock: ntcp_clock::TransportClock,
    started: u64,
    #[cfg(test)]
    test_now: Option<u64>,
    #[cfg(test)]
    clock_reads: u64,
    #[cfg(test)]
    test_origin: u64,
    #[cfg(test)]
    test_clock_failure: bool,
    #[cfg(test)]
    virtual_clocks: Option<std::sync::Arc<VirtualClocks>>,
    #[cfg(test)]
    mock_io: Option<std::sync::Arc<std::sync::Mutex<crate::test_support::MockIoState>>>,
    port_index: ports::PortIndex,
    port_sockets: BTreeSet<(u16, u64)>,
    port_connections: HashMap<u16, HashSet<ConnectionId>>,
    ephemeral: ntcp::EphemeralPorts,
    ephemeral_ports: std::ops::RangeInclusive<u16>,
    next_id: u64,
    detached: Vec<ConnectionId>,
    detached_waiting: HashSet<ConnectionId>,
    egress: Option<egress::Egress>,
    reservation_timeout_us: u64,
    timestamp_cookie: u64,
    timestamp_total: usize,
    kept_packets: KeptPackets,
    child_timestamps: HashMap<ConnectionId, crate::timestamping::Options>,
    rx_software_children: usize,
    pending: pending::Pending,
    child_timeouts: HashMap<ConnectionId, ChildOptionsSnapshot>,
    children_reclaimed: u64,
    connection_options: HashMap<ConnectionId, ConnectionOptions>,
    pending_dscp_rebinds: HashMap<ConnectionId, u8>,
    options_reclaimed: u64,
    backend_mark_nonzero: bool,
}

fn unicast(ip: impl Into<IpAddr>) -> bool { crate::ip::unicast(ip.into()) }
fn context(io: &crate::IoConfig) -> Result<(IpAddr, u8)> { port_context(&io.interface, io.address, io.prefix) }

fn port_context(interface: &str, address: IpAddr, prefix: Option<u8>) -> Result<(IpAddr, u8)> {
    let mut list = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } < 0 { return Err(errno()); }
    let (mut cursor, mut found, mut duplicate) = (list, None, false);
    unsafe {
        while let Some(entry) = cursor.as_ref() {
            if !entry.ifa_addr.is_null() && !entry.ifa_netmask.is_null() {
                let pair = match (*entry.ifa_addr).sa_family as i32 {
                    AF_INET => Some((
                        IpAddr::V4(Ipv4Addr::from((*entry.ifa_addr.cast::<sockaddr_in>()).sin_addr.s_addr.to_ne_bytes())),
                        IpAddr::V4(Ipv4Addr::from((*entry.ifa_netmask.cast::<sockaddr_in>()).sin_addr.s_addr.to_ne_bytes())),
                    )),
                    AF_INET6 => Some((
                        IpAddr::V6((*entry.ifa_addr.cast::<sockaddr_in6>()).sin6_addr.s6_addr.into()),
                        IpAddr::V6((*entry.ifa_netmask.cast::<sockaddr_in6>()).sin6_addr.s6_addr.into()),
                    )),
                    _ => None,
                };
                if let Some((addr, mask)) = pair {
                    let same_if = CStr::from_ptr(entry.ifa_name).to_bytes() == interface.as_bytes();
                    duplicate |= addr == address && (!crate::ip::link_local(addr) || same_if);
                    let (ones, valid_mask) = match mask {
                        IpAddr::V4(v) => { let o = u32::from(v).leading_ones(); (o, u32::from(v) == u32::MAX.checked_shl(32 - o).unwrap_or(0)) }
                        IpAddr::V6(v) => { let o = u128::from(v).leading_ones(); (o, u128::from(v) == u128::MAX.checked_shl(128 - o).unwrap_or(0)) }
                    };
                    if valid_mask && same_if && prefix.is_none_or(|p| u32::from(p) == ones)
                        && addr.is_ipv4() == address.is_ipv4()
                        && crate::ip::network(addr, ones as u8) == crate::ip::network(address, ones as u8)
                    {
                        found = Some((addr, ones as u8));
                    }
                }
            }
            cursor = entry.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    if duplicate || !unicast(address) { return Err(EADDRNOTAVAIL); }
    let pair = found.ok_or(EADDRNOTAVAIL)?;
    if crate::ip::network_or_broadcast(address, pair.1) { return Err(EADDRNOTAVAIL); }
    Ok(pair)
}

fn lock_buffers(endpoint: &mut Endpoint, cid: ConnectionId, s: &Socket) -> Result<()> {
    if s.send_locked { endpoint.set_send_buffer(cid, s.send_capacity).map_err(engine)?; }
    if s.receive_locked { endpoint.set_receive_buffer(cid, s.receive_capacity).map_err(engine)?; }
    Ok(())
}
fn apply_options(endpoint: &mut Endpoint, local: IpAddr, default_hop_limit: u8, cid: ConnectionId, s: &Socket) -> Result<()> {
    endpoint.set_keepalive(cid, s.keepalive_config()).map_err(engine)?;
    endpoint.set_application_timeout(cid, user_timeout_us(s.user_timeout_ms)?).map_err(engine)?;
    endpoint.set_handshake_retransmission_limit(cid, s.syn_retries).map_err(engine)?;
    endpoint.set_user_mss(cid, s.user_mss).map_err(engine)?;
    endpoint.set_hop_limit(cid, s.wire_hop_limit(local, default_hop_limit)).map_err(engine)?;
    endpoint.set_dscp(cid, s.wire_tos(local) >> 2).map_err(engine)?;
    endpoint.set_mark(cid, s.mark).map_err(engine)?;
    endpoint.set_reuse_address(cid, s.reuse).map_err(engine)?;
    endpoint.set_nagle(cid, !s.nodelay).map_err(engine)?;
    endpoint.set_cork(cid, s.cork).map_err(engine)?;
    if s.timestamps.options.flags != 0 {
        endpoint.set_rx_timestamp_capacity(cid, timestamps::PHASES).map_err(engine)?;
        endpoint.set_tx_timestamp_capacity(cid, timestamps::PHASES).map_err(engine)?;
    }
    Ok(())
}
fn random_secret() -> Result<[u8; 32]> {
    let mut secret = [0u8; 32];
    ports::fill(&mut secret)?;
    Ok(secret)
}

impl Owner {
    fn new(config: &SocketConfig) -> Result<Self> {
        let (name, local) = (&config.io.interface, config.io.address);
        let tun = Tun::open(name).map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
        let index = backend::interface_index(name)?;
        let subnet = context(&config.io)?;
        let tcp = backend::backend_config_family(config.tcp.clone(), &tun, local)?;
        let mut ports = Vec::new();
        ports.try_reserve_exact(1 + config.ports.len()).map_err(|_| ENOMEM)?;
        ports.push(backend::Port::new(local, subnet, Some(tun)));
        for port in &config.ports {
            let tun = Tun::open(&port.interface).map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
            let mut extra = backend::Port::new(port.address, port_context(&port.interface, port.address, port.prefix)?, Some(tun));
            extra.index = backend::interface_index(&port.interface)?;
            ports.push(extra);
        }
        Self::finish_backend(ports, config, tcp, u64::from(index), true)
    }
    fn initialize_socket_config(&mut self, config: &SocketConfig) -> Result<()> {
        self.segment_routes = config.segment_routes.clone();
        self.apply_socket_config_at(config, self.started)
    }
    #[cfg(test)]
    fn apply_socket_config(&mut self, config: &SocketConfig) -> Result<()> {
        let now = self.clock()?;
        self.apply_socket_config_at(config, now)
    }
    fn apply_socket_config_at(&mut self, config: &SocketConfig, now: u64) -> Result<()> {
        let managed = config.fast_open_keys_managed().map_err(|_| EINVAL)?;
        if self.socket_policy.notsent_lowat != config.socket.notsent_lowat { self.touch_all(); }
        self.socket_policy = config.socket;
        self.endpoint.set_fast_open_cookie_lifetime(config.fast_open_cookie_lifetime);
        if managed {
            if self.fast_open_keys.as_ref().is_none_or(|k| k.policy != config.fast_open_cookie_policy || k.lifetime != config.fast_open_cookie_lifetime) {
                self.fast_open_keys = Some(ManagedFastOpenKeys {
                    policy: config.fast_open_cookie_policy.clone(),
                    lifetime: config.fast_open_cookie_lifetime,
                    next_rotation: now,
                    last_error: None,
                });
            }
            self.rotate_fast_open_keys(now)?;
        } else {
            self.fast_open_keys = None;
            if let Some(lease) = config.fast_open_key_lease {
                let key = match &config.fast_open_cookie_policy {
                    FastOpenCookiePolicy::HmacSha256 => ntcp::FastOpenServerKey::HmacSha256(random_secret()?),
                    #[cfg(feature = "tfo-linux-cookie")]
                    FastOpenCookiePolicy::LinuxSipHash24(k) => ntcp::FastOpenServerKey::LinuxSipHash24(k.clone()),
                };
                self.endpoint.install_fast_open_key(now, key, lease, false).map_err(engine)?;
            } else {
                if !self.fast_open_configured && matches!(config.fast_open_cookie_policy, FastOpenCookiePolicy::HmacSha256) {
                    let key = self.fast_open_secret()?;
                    self.endpoint.try_set_fast_open_hmac_key(key).map_err(engine)?;
                }
                self.endpoint.try_set_fast_open_cookie_policy(config.fast_open_cookie_policy.clone()).map_err(engine)?;
            }
        }
        #[cfg(feature = "tfo-linux-cookie")]
        self.configure_external_fast_open_keys(config, managed)?;
        for &(destination, policy) in &config.routes {
            self.endpoint.set_destination_route(now, destination, Some(policy)).map_err(engine)?;
        }
        self.fast_open_configured = true;
        Ok(())
    }
    #[cfg(feature = "tfo-linux-cookie")]
    fn configure_external_fast_open_keys(&mut self, config: &SocketConfig, managed: bool) -> Result<()> {
        let mut keys = Vec::new();
        keys.try_reserve_exact(config.fast_open_keys.len() + 1).map_err(|_| ENOMEM)?;
        if let (false, FastOpenCookiePolicy::LinuxSipHash24(key), Some(lease)) = (managed, &config.fast_open_cookie_policy, config.fast_open_key_lease) {
            keys.push(crate::ConfiguredFastOpenKey { key: key.clone(), lease });
        }
        keys.extend(config.fast_open_keys.iter().cloned());
        self.external_fast_open_keys = keys;
        Ok(())
    }
    fn fast_open_secret(&mut self) -> Result<[u8; 32]> {
        #[cfg(test)]
        if let Some(reads) = &mut self.fast_open_entropy {
            return reads.pop_front().expect("unexpected Fast Open entropy consumption");
        }
        random_secret()
    }
    fn rotate_fast_open_keys(&mut self, now: u64) -> Result<()> {
        let Some(keys) = &self.fast_open_keys else { return Ok(()) };
        if now < keys.next_rotation { return Ok(()); }
        let (lifetime, policy) = (keys.lifetime, keys.policy.clone());
        let result = (|| {
            let lease = ntcp::FastOpenKeyLease::for_lifetime(now, lifetime, self.defaults.connection.timebase, true).map_err(|_| EINVAL)?;
            let bytes = self.fast_open_secret()?;
            let key = match policy {
                FastOpenCookiePolicy::HmacSha256 => ntcp::FastOpenServerKey::HmacSha256(bytes),
                #[cfg(feature = "tfo-linux-cookie")]
                FastOpenCookiePolicy::LinuxSipHash24(_) => ntcp::FastOpenServerKey::LinuxSipHash24(LinuxSipHash24Key::new(bytes[..16].try_into().unwrap())),
            };
            self.endpoint.install_fast_open_key(now, key, lease, true).map_err(engine)
        })();
        let keys = self.fast_open_keys.as_mut().unwrap();
        keys.next_rotation = now.checked_add(lifetime.as_micros()).unwrap_or(u64::MAX);
        keys.last_error = result.as_ref().err().copied();
        if let Err(error) = result {
            eprintln!("ntcp: Fast Open key rotation failed ({error}); credential deadlines retained");
        }
        result
    }
    pub(super) fn host(&self) -> &ntcp_host::Host { self.host.as_ref().expect("host attached") }
    #[cfg(test)]
    fn with_config(
        local: impl Into<IpAddr>,
        subnet: (impl Into<IpAddr>, u8),
        secret: [u8; 32],
        tun: Option<Tun>,
        config: EndpointConfig,
    ) -> Result<Self> {
        let mut ports = Vec::new();
        ports.try_reserve_exact(1).map_err(|_| ENOMEM)?;
        ports.push(backend::Port::new(local.into(), (subnet.0.into(), subnet.1), tun));
        let mut owner = Self::with_ports(ports, secret, config)?;
        owner.attach_backend_host(1)?;
        Ok(owner)
    }
    #[cfg(test)]
    fn with_ports(ports: Vec<backend::Port>, secret: [u8; 32], config: EndpointConfig) -> Result<Self> {
        let (mut owner, source) = Self::prepare_ports(ports, secret, config)?;
        // An owner with no packet I/O uses the bare endpoint's uncached heap.
        if (0..owner.ports.len()).any(|i| owner.port_io(i).is_some()) {
            owner.endpoint.enable_tx_chunk_source(source).map_err(engine)?;
        }
        owner.allocate_copy()?;
        Ok(owner)
    }
    fn allocate_copy(&mut self) -> Result<()> {
        self.copy.try_reserve_exact(COPY_BYTES).map_err(|_| ENOMEM)?;
        self.copy.resize(COPY_BYTES, 0);
        Ok(())
    }
    fn prepare_ports(
        ports: Vec<backend::Port>, secret: [u8; 32], config: EndpointConfig,
    ) -> Result<(Self, Box<dyn ntcp::TxChunkSource>)> {
        let local = ports.first().ok_or(EINVAL)?.address;
        let mut addresses = Vec::new();
        addresses.try_reserve_exact(ports.len()).map_err(|_| ENOMEM)?;
        addresses.extend(ports.iter().map(|p| (p.address, p.subnet)));
        let (defaults, owned) = (config.clone(), addresses.clone());
        let valid = move |ip: IpAddr| {
            ip.is_ipv4() == local.is_ipv4()
                && unicast(ip)
                && owned.iter().all(|&(_, (addr, prefix))| match (ip, addr) {
                    (IpAddr::V4(ip), IpAddr::V4(a)) => prefix > 30 || u32::from(ip) != u32::from(a) | u32::MAX.checked_shr(prefix as u32).unwrap_or(0),
                    (IpAddr::V6(_), IpAddr::V6(_)) => true,
                    _ => false,
                })
        };
        let own = move |ip: IpAddr| addresses.iter().any(|&(a, _)| a == ip);
        let mut clock = ntcp_clock::TransportClock::new().map_err(clock_failure)?;
        let started = clock.sample().map_err(clock_failure)?.ticks;
        #[cfg(test)]
        let (test_origin, started) = (started, 0);
        let endpoint = Endpoint::new(config, secret, started, move |r| match r {
            AddressValidation::Bind { local: b } => b.is_unspecified() || unicast(b),
            AddressValidation::Open { local: s, remote } => own(s) && valid(remote),
            AddressValidation::Incoming { source, destination } => own(destination) && valid(source),
            AddressValidation::Route { .. } => false,
        })
        .map_err(engine)?;
        let (source, tx_chunk_size) = if ports.len() == 1 && let Some(eth) = &ports[0].ethernet {
            let source = eth.io.tx_chunk_source();
            let size = source.chunk_size();
            (source, Some(size))
        } else {
            (Box::new(ntcp_io::HeapChunkSource::default()) as Box<dyn ntcp::TxChunkSource>, None)
        };
        let ephemeral = endpoint.ephemeral_ports().map_err(engine)?;
        let owner = Self {
            fast_open_keys: None,
            #[cfg(feature = "tfo-linux-cookie")]
            external_fast_open_keys: Vec::new(),
            fast_open_configured: false,
            #[cfg(test)]
            fast_open_entropy: None,
            endpoint, host: None, ports, receive_cursor: 0, copy: Vec::new(),
            completed: Vec::new(), icmp_packet: Vec::new(), icmp_wire: Vec::new(),
            ipv4_clock: Default::default(), defaults, socket_policy: Default::default(),
            segment_routes: Vec::new(), sockets: BTreeMap::new(),
            connection_holders: HashMap::new(), listener_holders: HashMap::new(),
            changed: Vec::new(), changed_drain: Vec::new(), leased: HashSet::new(),
            stamping: BTreeSet::new(), tx_chunk_size, change_log: Vec::new(), changes: 0, announced: 0, rx_software: 0,
            local, clock, started, control: None,
            #[cfg(test)] test_now: None, #[cfg(test)] clock_reads: 0,
            #[cfg(test)] test_origin, #[cfg(test)] test_clock_failure: false,
            #[cfg(test)] virtual_clocks: None,
            #[cfg(test)] mock_io: None,
            port_index: ports::PortIndex::new(), port_sockets: BTreeSet::new(),
            port_connections: HashMap::new(), ephemeral, ephemeral_ports: ports::RANGE,
            next_id: 1, detached: Vec::new(), detached_waiting: HashSet::new(), egress: None,
            reservation_timeout_us: 1_000_000, timestamp_cookie: 1, timestamp_total: 0, kept_packets: KeptPackets::default(),
            child_timestamps: HashMap::new(), rx_software_children: 0, pending: Default::default(),
            child_timeouts: HashMap::new(), children_reclaimed: 0,
            connection_options: HashMap::new(), pending_dscp_rebinds: HashMap::new(), options_reclaimed: 0, backend_mark_nonzero: false,
        };
        Ok((owner, source))
    }
    fn check_address(&self, addr: SocketAddr) -> Result<()> {
        if addr.is_ipv4() != self.local.is_ipv4() { return Err(EAFNOSUPPORT); }
        if let SocketAddr::V6(v) = addr && (v.flowinfo() != 0 || v.ip().to_ipv4_mapped().is_some()) {
            return Err(EOPNOTSUPP);
        }
        Ok(())
    }
    fn assigned(&self, port: &backend::Port) -> bool {
        let (backend::Resolution::Discovery, Some(link), IpAddr::V6(address)) = (&port.resolution, port.link(), port.address) else {
            return true;
        };
        self.host().neighbor_address_state(link, address) == Some(ntcp_host::AddressState::Assigned)
    }
    fn owns(&self, ip: IpAddr) -> bool { self.ports.iter().any(|p| p.address == ip) }
    fn zones(&self) -> impl Iterator<Item = address_policy::Zone> + '_ { self.ports.iter().filter_map(backend::Port::zone) }
    fn resolve_zone(&self, addr: SocketAddr) -> Result<Option<address_policy::Zone>> {
        match addr {
            SocketAddr::V6(v) if v.ip().is_unicast_link_local() => match v.scope_id() {
                0 => Err(EINVAL),
                index => self.zones().find(|z| z.index == index).map(Some).ok_or(ENODEV),
            },
            _ => Ok(None),
        }
    }
    fn connect_zone(&self, id: u64, remote: SocketAddr) -> Result<Option<address_policy::Zone>> {
        let bound = self.sockets[&id].zone;
        let zone = match remote {
            SocketAddr::V6(v) if v.ip().is_unicast_link_local() && v.scope_id() == 0 => Some(bound.ok_or(EINVAL)?),
            SocketAddr::V6(v) if v.ip().is_unicast_link_local() => {
                if bound.is_some_and(|b| b.index != v.scope_id()) { return Err(EINVAL); }
                let zone = self.resolve_zone(remote)?;
                if bound.is_some_and(|b| Some(b) != zone) { return Err(EINVAL); }
                zone
            }
            _ => bound,
        };
        if zone.is_some_and(|z| !self.zones().any(|live| live == z)) { return Err(ENODEV); }
        Ok(zone)
    }
    fn connection_zone(&self, cid: ConnectionId) -> Result<Option<address_policy::Zone>> {
        let Some(link) = self.endpoint.retained_scoped_tuple(cid).map_err(engine)?.zone() else { return Ok(None) };
        self.zones().find(|z| z.link == link).map(Some).ok_or(ENODEV)
    }
    /// Lends `work` the one buffer for copies. The runtime does one thing at a time, so nobody else needs it
    /// meanwhile, and the limit for buffer memory knows it from the start.
    fn with_copy<T>(&mut self, work: impl FnOnce(&mut Self, &mut [u8]) -> T) -> T {
        let mut copy = std::mem::take(&mut self.copy);
        let result = work(self, &mut copy);
        self.copy = copy;
        result
    }
    fn options_limit(&self) -> usize { self.defaults.max_connections }
    fn request_limit(&self) -> usize { REQUESTS }
    /// A reader and a writer for each connection and an acceptor for each listener that the
    /// configuration allows, and never fewer than the other requests get.
    fn wait_limit(&self) -> usize {
        self.defaults.max_connections.saturating_mul(2).saturating_add(self.defaults.max_listeners).max(REQUESTS)
    }
    fn fresh_socket(&self, flags: i32) -> Socket {
        let mut s = Socket::new(flags);
        (s.domain, s.v6only) = (crate::ip::family(self.local), self.local.is_ipv6());
        let c = &self.defaults.connection;
        (s.send_capacity, s.receive_capacity, s.user_mss, s.nodelay) = (c.send_capacity, c.receive_capacity, c.user_mss, !c.nagle);
        (s.tos, s.ipv6_tclass) = (self.defaults.dscp << 2, self.defaults.dscp << 2);
        if let Some(k) = c.keepalive {
            (s.keepalive, s.idle, s.interval, s.probes) = (true, (k.idle_us / 1_000_000) as i32, (k.interval_us / 1_000_000) as i32, k.probes as i32);
        }
        s
    }
    fn admission_command(&self, op: &Op) -> bool {
        matches!(op, Op::SetFastOpenClientEnabled(_) | Op::SetFastOpenClientDefaultPolicy(_) | Op::SetDestinationRoute(..))
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
    //# Queue for processing after entering ESTABLISHED state.  If there
    //# is no room to queue this request, respond with "error:
    //# insufficient resources".

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.3
    //# If insufficient incoming segments are queued to satisfy the
    //# request, queue the request.  If there is no queue space to
    //# remember the RECEIVE, respond with "error: insufficient
    //# resources".
    fn admission_full(&self, request: &Request) -> bool {
        if self.admission_command(&request.op) { return false; }
        match request.op {
            // Delivery is irrevocable. There can be at most one such request per socket.
            Op::Skip(..) => false,
            Op::Wait(..) => self.pending.waits() >= self.wait_limit(),
            Op::Close => self.pending.closes >= self.request_limit(),
            _ => self.pending.others() >= self.request_limit(),
        }
    }
    // "Insufficient resources" is ENOBUFS, as on Linux. EAGAIN would tell a caller that its
    // timeout has passed, or make it try again at once.
    fn admit_request(&mut self, mut r: Request) {
        if let Op::Withdraw(waiter) = &r.op {
            if let Some(request) = self.pending.withdraw(r.id, waiter) { self.conclude(*request, EINTR); }
            return;
        }
        // A close takes effect in its first turn, so it is refused before that or not at all.
        let refused = matches!(r.op, Op::Close) && self.admission_full(&r);
        if !refused && self.service(&mut r) { return; }
        if refused || self.admission_full(&r) { self.conclude(r, ENOBUFS); } else { self.pending.push_back(r); }
    }
    /// Ends a request before its time: with what it has already transferred, or the error.
    fn conclude(&mut self, mut request: Request, error: i32) {
        let result = match request.send.take() {
            Some(mut send) => self.finish_send(request.id, &mut send, Err(error)),
            None => Err(error),
        };
        let _ = request.reply.send(result);
    }
    #[inline(always)]
    pub(super) fn monotonic_now(&self) -> MonotonicTime {
        #[cfg(test)]
        if let Some(vc) = &self.virtual_clocks { return vc.monotonic_now(); }
        MonotonicTime::real_now()
    }
    #[inline(always)]
    pub(super) fn realtime_ns(&self) -> u64 {
        #[cfg(test)]
        if let Some(vc) = &self.virtual_clocks { return vc.realtime_ns(); }
        timestamps::realtime()
    }
    fn clock(&mut self) -> Result<u64> {
        #[cfg(test)]
        {
            self.clock_reads += 1;
            if self.test_clock_failure { return Err(EIO); }
            if let Some(vc) = self.virtual_clocks.clone() {
                let (ticks, suspended) = vc.sample_transport();
                return self.accept_sample(ntcp_clock::TransportSample { ticks, suspended });
            }
            if let Some(now) = self.test_now { return Ok(now); }
        }
        let sample = self.clock.sample().map_err(clock_failure)?;
        #[cfg(test)]
        let sample = ntcp_clock::TransportSample { ticks: sample.ticks.wrapping_sub(self.test_origin), ..sample };
        self.accept_sample(sample)
    }
    fn accept_sample(&mut self, sample: ntcp_clock::TransportSample) -> Result<u64> {
        if sample.suspended != 0 {
            self.endpoint.resume(sample.ticks, sample.suspended).map_err(|_| EIO)?;
        }
        Ok(sample.ticks)
    }
    #[cfg(test)]
    fn now(&self) -> u64 {
        if let Some(vc) = &self.virtual_clocks { return vc.transport_us(); }
        self.test_now.unwrap_or_else(|| {
            let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) }, 0);
            (time.tv_sec as u64 * 1_000_000 + time.tv_nsec as u64 / 1_000).wrapping_sub(self.test_origin)
        })
    }
    #[cfg(test)]
    fn advance_clock(&mut self, micros: u64) {
        if let Some(vc) = &self.virtual_clocks { vc.advance_transport_us(micros); }
        else { self.test_origin = self.test_origin.wrapping_sub(micros); }
    }
    fn service(&mut self, request: &mut Request) -> bool {
        if let Some((cid, linger)) = request.closing {
            if self.endpoint.is_output_reserved(cid) || self.endpoint.ready_connections().any(|id| id == cid) {
                return false;
            }
            if linger.waiting(self.monotonic_now()) && matches!(
                self.endpoint.state(cid),
                Ok(State::SynReceived | State::Established | State::CloseWait | State::FinWait1 | State::Closing | State::LastAck)
            ) {
                return false;
            }
            // Nobody waits any more. The connection may be gone.
            let _ = self.endpoint.set_lingering(cid, false);
            let _ = request.reply.send(Ok(Reply::default()));
            return true;
        }
        if self.command_held(request.id, &request.op) {
            if request.send.as_ref().is_some_and(LogicalSend::continuing_nonblocking) {
                let mut send = request.send.take().unwrap();
                let res = self.finish_send(request.id, &mut send, Ok(()));
                let _ = request.reply.send(res);
                return true;
            }
            return false;
        }
        let (op, wait) = if let Op::Wait(op, _) = &request.op { (&**op, true) } else { (&request.op, false) };
        if matches!(op, Op::Send(..) | Op::SendTo(..)) {
            if request.send.is_none() {
                let (sources, flags, stamp, dest) = match op {
                    Op::Send(s, f) => (s.clone(), *f, None, None),
                    Op::SendTo(s, f, d, st) => (s.clone(), *f, *st, *d),
                    _ => unreachable!(),
                };
                match LogicalSend::new(self, request.id, sources, flags, stamp, dest) {
                    Ok(send) => request.send = Some(send),
                    Err(e) => { let _ = request.reply.send(Err(e)); return true; }
                }
            }
            return self.service_send(request, wait);
        }
        let now_mono = self.monotonic_now();
        let closing = (self.egress.is_some() && matches!(op, Op::Close))
            .then(|| self.sockets.get(&request.id).and_then(|s| match s.handle {
                Handle::Connection(cid) => Some((cid, LingerWait::new(s.linger, now_mono))),
                _ => None,
            }))
            .flatten();
        let result = self.execute(request.id, op.clone());
        if let Op::Skip(_, input) = op { input.skipping.store(false, Ordering::Release); }
        if result.is_ok() && let Some((cid, linger)) = closing {
            let _ = self.endpoint.set_lingering(cid, linger != LingerWait::Off);
            request.closing = closing;
            return false;
        }
        if matches!(result, Err(EAGAIN)) && wait
            && self.sockets.get(&request.id).is_some_and(|s| s.flags & SOCK_NONBLOCK == 0)
            && request.deadline.is_none_or(|d| self.monotonic_now() < d)
        {
            return false;
        }
        let _ = request.reply.send(result);
        true
    }
    fn output_packet_len(&self) -> usize {
        crate::ip::header_len(self.local)
            + usize::from(self.defaults.connection.send_ip_payload_limit)
                .min(usize::from(self.defaults.connection.mss) + 60)
                .min(65515)
    }
    fn service_before_output(&mut self, after_output: &mut Vec<(u64, Box<Request>, bool)>) {
        let now = self.pending.has_deadlines().then(|| self.monotonic_now());
        for turn in 0..self.pending.begin_pass() {
            let Some((arrival, mut request)) = self.pending.take(now, turn) else { break };
            let early = request.send.as_ref().is_some_and(LogicalSend::waiting_fast_open)
                || (matches!(&request.op, Op::Wait(op, _) if matches!(**op, Op::Read(_) | Op::Peek(_) | Op::ReadTo(..) | Op::Readable))
                    && self.sockets.get(&request.id).is_some_and(|s| s.error == 0));
            if early && self.service(&mut request) {
                self.pending.finish(arrival, &request);
            } else {
                after_output.push((arrival, request, early));
            }
        }
    }
    fn service_after_output(&mut self, after_output: &mut Vec<(u64, Box<Request>, bool)>) {
        for (arrival, mut request, retried) in after_output.drain(..) {
            if !retried && self.service(&mut request) {
                self.pending.finish(arrival, &request);
            } else {
                self.pending.put_back(arrival, request);
            }
        }
    }
    #[cfg(test)]
    fn step_once(&mut self) -> Result<()> {
        assert!(self.egress.is_some());
        let frame = 65535 + self.link_offset();
        let mut after_output = Vec::with_capacity(BUDGET);
        self.poll_mtu_refresh();
        let now = self.clock()?;
        self.expire_egress(now)?;
        let now = self.clock()?;
        let _ = self.rotate_fast_open_keys(now);
        self.endpoint.on_timeout(now, BUDGET).map_err(engine)?;
        self.with_copy(|owner, copy| owner.receive_batch(&mut copy[..frame])).map_err(|_| EIO)?;
        self.poll_backend_timestamps().map_err(|_| EIO)?;
        for p in &mut self.ports {
            if let Some(b) = &mut p.ethernet {
                b.io.reclaim_transmit(BUDGET).map_err(|_| EIO)?;
            }
        }
        self.events();
        self.collect_zero_copy();
        self.service_before_output(&mut after_output);
        self.service_discovery();
        self.service_egress()?;
        self.events();
        self.collect_zero_copy();
        self.service_after_output(&mut after_output);
        self.collect_connection_options();
        self.release_detached();
        self.collect_paths()?;
        self.service_control();
        for p in &mut self.ports {
            if let Some(b) = &mut p.ethernet {
                b.io.flush_transmit().map_err(|_| EIO)?;
            }
        }
        Ok(())
    }
    fn run(&mut self, rx: Receiver<Request>, stop: &std::sync::atomic::AtomicBool) {
        assert!(self.egress.is_some());
        let frame = 65535 + self.link_offset();
        let mut after_output = Vec::with_capacity(BUDGET);
        'run: while !stop.load(Ordering::Acquire) {
            self.poll_mtu_refresh();
            let Ok(now) = self.clock() else { break };
            if self.expire_egress(now).is_err() { break; }
            let Ok(now) = self.clock() else { break };
            let _ = self.rotate_fast_open_keys(now);
            if self.endpoint.on_timeout(now, BUDGET).is_err()
                || self.with_copy(|owner, copy| owner.receive_batch(&mut copy[..frame])).is_err()
                || self.poll_backend_timestamps().is_err()
                || self.ports.iter_mut().any(|p| p.ethernet.as_mut().is_some_and(|b| b.io.reclaim_transmit(BUDGET).is_err()))
            {
                break 'run;
            }
            self.events();
            self.collect_zero_copy();
            self.service_before_output(&mut after_output);
            self.service_discovery();
            if self.service_egress().is_err() { break 'run; }
            self.events();
            self.collect_zero_copy();
            self.service_after_output(&mut after_output);
            self.collect_connection_options();
            self.release_detached();
            if self.collect_paths().is_err() { break 'run; }
            self.service_control();
            if self.ports.iter_mut().any(|p| p.ethernet.as_mut().is_some_and(|b| b.io.flush_transmit().is_err())) {
                break 'run;
            }
            self.announce();
            let wait = if self.pending.has_woken() { std::time::Duration::ZERO } else { self.output_wait() };
            let full = self.pending.closes.min(self.pending.others()) >= self.request_limit();
            if full && self.egress.as_ref().is_some_and(|e| e.has_held()) {
                std::thread::sleep(wait);
                continue;
            }
            match rx.recv_timeout(wait) {
                Ok(r) => {
                    self.admit_request(r);
                    for _ in 1..BUDGET {
                        let Ok(r) = rx.try_recv() else { break };
                        self.admit_request(r);
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => (),
            }
        }
        for (arrival, request, _) in after_output { self.pending.put_back(arrival, request); }
        let error = if stop.load(Ordering::Acquire) { ECANCELED } else { EIO };
        for request in self.pending.drain() { self.conclude(*request, error); }
    }
    fn start_control(&mut self, config: Option<&ntcp_path_control::ControlConfig>) -> Result<()> {
        let Some(config) = config else { return Ok(()) };
        let host = self.host.as_mut().expect("host attached");
        let server = ntcp_path_control::Server::bind(config, host.administration(), self.endpoint.caller_timebase())
            .map_err(|e| e.raw_os_error().unwrap_or(EINVAL))?;
        self.control = Some(server);
        Ok(())
    }
    fn service_control(&mut self) {
        if self.control.is_none() { return; }
        let Ok(now) = self.clock() else { return };
        if let (Some(server), Some(host)) = (&mut self.control, &mut self.host) {
            server.service(host, &mut self.endpoint, now);
        }
    }
    fn collect_paths(&mut self) -> Result<()> {
        self.host.as_mut().expect("host attached").collect(&self.endpoint).map_err(host_error)
    }
    fn prune_child_timeouts(&mut self) {
        let since = self.children_reclaimed;
        let (endpoint, timeouts, stamps, rx) = (&self.endpoint, &mut self.child_timeouts, &mut self.child_timestamps, &mut self.rx_software_children);
        match reclaimed_since(endpoint, since) {
            Some(reclaimed) => for cid in reclaimed {
                timeouts.remove(&cid);
                if let Some(opt) = stamps.remove(&cid) {
                    *rx -= usize::from(opt.flags & crate::timestamping::RX_SOFTWARE != 0);
                }
            },
            None => {
                timeouts.retain(|&cid, _| endpoint.connection_exists(cid));
                stamps.retain(|&cid, _| endpoint.connection_exists(cid));
                *rx = stamps.values().filter(|o| o.flags & crate::timestamping::RX_SOFTWARE != 0).count();
            }
        }
        self.children_reclaimed = self.endpoint.reclaimed();
    }
    #[cfg(test)]
    fn input(&mut self, now: u64, ip: ntcp::IpMetadata, traffic_class: u8, bytes: &[u8]) -> std::result::Result<ntcp::InputDisposition, ntcp_host::Error> {
        let rt = self.realtime_ns();
        let stamps = ntcp::RxPacketTimestamps {
            software: self.software_rx_enabled().then(|| ntcp::RxTimestamp { value: rt, clock: ntcp::TimestampClock::RealtimeNanoseconds }),
            hardware: None,
        };
        self.input_stamped(now, ip, traffic_class, bytes, stamps)
    }
    #[cfg(test)]
    fn input_stamped(
        &mut self, now: u64, ip: ntcp::IpMetadata, traffic_class: u8, bytes: &[u8], stamps: ntcp::RxPacketTimestamps,
    ) -> std::result::Result<ntcp::InputDisposition, ntcp_host::Error> {
        let arrival = self.ports[0].link().expect("host attached");
        self.input_segmented(now, arrival, ip, traffic_class, ntcp::Ipv4Options::default(), bytes, stamps, None)
    }
    pub(super) fn arrival_connection(&self, tuple: ntcp::Tuple, arrival: ntcp_host::path::LinkId) -> Option<ConnectionId> {
        self.endpoint.scoped_connection_id(ntcp::ScopedTuple::new(tuple, Self::arrival_zone(tuple, arrival))?)
    }
    fn arrival_zone(tuple: ntcp::Tuple, arrival: ntcp_host::path::LinkId) -> Option<ntcp_host::path::LinkId> {
        (crate::ip::link_local(tuple.local.ip()) || crate::ip::link_local(tuple.remote.ip())).then_some(arrival)
    }
    #[allow(clippy::too_many_arguments)]
    fn input_segmented(
        &mut self,
        now: u64,
        arrival: ntcp_host::path::LinkId,
        ip: ntcp::IpMetadata,
        traffic_class: u8,
        options: ntcp::Ipv4Options,
        bytes: &[u8],
        stamps: ntcp::RxPacketTimestamps,
        segment_size: Option<core::num::NonZeroU16>,
    ) -> std::result::Result<ntcp::InputDisposition, ntcp_host::Error> {
        self.host.as_mut().expect("host attached").collect(&self.endpoint)?;
        let tuple = bytes.get(..4).map(|p| ntcp::Tuple {
            local: SocketAddr::new(ip.destination, u16::from_be_bytes([p[2], p[3]])),
            remote: SocketAddr::new(ip.source, u16::from_be_bytes([p[0], p[1]])),
        });
        let before = tuple.and_then(|t| self.arrival_connection(t, arrival));
        let before_state = before.and_then(|cid| self.endpoint.state(cid).ok());
        let listener = tuple.and_then(|t| self.endpoint.matching_scoped_listener(t.local, Self::arrival_zone(t, arrival)));
        let listener_options = listener.and_then(|l| self.listener_socket(l)).map(|id| {
            let s = &self.sockets[&id];
            (s.wire_tos(self.local), s.wire_discover(self.local), s.zerocopy, s.mark, s.reuse)
        });
        let time_wait_reuse = self.defaults.reuse_time_wait
            && (before_state == Some(State::TimeWait)
                || tuple.is_some_and(|t| {
                    ntcp::ScopedTuple::new(t, Self::arrival_zone(t, arrival))
                        .is_some_and(|scoped| self.endpoint.time_wait_deadline(scoped).is_some())
                }));
        let stateless_cookie_syn = before.is_none()
            && !time_wait_reuse
            && listener.is_some_and(|lid| match self.endpoint.syn_cookies() {
                ntcp::SynCookies::Always => true,
                ntcp::SynCookies::Overflow => self.endpoint.listener_syn_queue_full(lid) == Ok(true),
                ntcp::SynCookies::Off => false,
            });
        if listener_options.is_some()
            && !stateless_cookie_syn
            && before.is_none_or(|id| matches!(self.endpoint.state(id), Ok(State::TimeWait) | Err(_)))
            && ntcp::wire::parse(ip, bytes).is_ok_and(|seg| seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK | ntcp::wire::RST) == ntcp::wire::SYN)
        {
            self.collect_connection_options();
            if self.connection_options.len() == self.options_limit() {
                return Err(EndpointError::LimitReached.into());
            }
        }
        let pair = if self.stamping.is_empty() {
            None
        } else {
            Some(ClockPair::sample(self).map_err(|_| EndpointError::Connection(Error::AmbiguousTimeJump))?)
        };
        let metadata = ntcp::RxPacketMetadata { timestamps: stamps, tcp_segment_size: segment_size, tcp_checksum_verified: false };
        let host = self.host.as_mut().expect("host attached");
        let result = self.endpoint
            .input_with_path_provider(now, arrival, ip, traffic_class, options, bytes, metadata, listener_options.map_or(self.defaults.dscp, |p| p.0 >> 2), host)
            .map_err(ntcp_host::Error::from);
        if let Some(pair) = pair { self.drain_timestamps(pair); }
        self.prune_child_timeouts();
        self.collect_connection_options();
        let new_child = tuple
            .and_then(|t| self.arrival_connection(t, arrival))
            .filter(|cid| Some(*cid) != before && !self.connection_options.contains_key(cid));
        if let Some(cid) = new_child
            && listener_options.is_some()
            && self.connection_options.len() >= self.options_limit()
        {
            self.rollback_connection(cid);
            return Err(EndpointError::LimitReached.into());
        }
        if let Some(cid) = new_child && let Some(listener) = listener.and_then(|l| self.listener_socket(l)) {
            let s = &self.sockets[&listener];
            self.child_timestamps.insert(cid, s.timestamps.options);
            self.rx_software_children += usize::from(s.timestamps.options.flags & crate::timestamping::RX_SOFTWARE != 0);
            let other = s.other_ip_policy(self.local);
            let fast_open = self.endpoint.is_fast_open_early(cid);
            self.child_timeouts.insert(cid, (
                listener, s.receive_timeout_us, s.send_timeout_us,
                ChildSocketFlags {
                    nodelay: s.nodelay, cork: s.cork, inq: s.inq, notsent_lowat: s.notsent_lowat,
                    freebind: s.freebind, other_tos: other.0, other_discover: other.1, linger: s.linger,
                    ttl: s.ttl, ipv6_unicast_hops: s.ipv6_unicast_hops,
                    recv_tclass: s.recv_tclass, recv_pktinfo: s.recv_pktinfo,
                    fast_open,
                },
            ));
        }
        if let Some(tuple) = tuple && let Some(cid) = self.arrival_connection(tuple, arrival) {
            if before_state == Some(State::SynReceived)
                && matches!(self.endpoint.state(cid), Ok(State::Established | State::CloseWait))
                && let Some((listener, _, _, flags)) = self.child_timeouts.get_mut(&cid)
                && !flags.fast_open
            {
                let listener = *listener;
                if let Some(s) = self.sockets.get_mut(&listener) {
                    let other = s.other_ip_policy(self.local);
                    flags.ttl = s.ttl;
                    flags.ipv6_unicast_hops = s.ipv6_unicast_hops;
                    flags.recv_tclass = s.recv_tclass;
                    flags.recv_pktinfo = s.recv_pktinfo;
                    flags.other_tos = other.0;
                    flags.other_discover = other.1;
                    let hop_limit = s.wire_hop_limit(self.local, self.defaults.hop_limit);
                    let wire_tos = s.wire_tos(self.local);
                    let acceptable = s.acceptable;
                    if acceptable {
                        s.readiness_generations[0] = s.readiness_generations[0].wrapping_add(1);
                    }
                    let _ = self.endpoint.set_hop_limit(cid, hop_limit);
                    if self.connection_options.get(&cid).is_some_and(|p| p.0 != wire_tos)
                        && self.try_rebind_inherited_dscp(cid, wire_tos).is_err()
                    {
                        self.pending_dscp_rebinds.insert(cid, wire_tos);
                    }
                    if acceptable {
                        self.touch(listener);
                    }
                }
            }
            if Some(cid) == new_child && let Some((tos, discover, _, mark, reuse)) = listener_options {
                self.endpoint.set_dscp(cid, tos >> 2)?;
                self.endpoint.set_mark(cid, mark)?;
                self.endpoint.set_reuse_address(cid, reuse)?;
                if self.local.is_ipv6()
                    && discover == IP_PMTUDISC_DONT
                    && self.endpoint.path_mtu_info(cid)?.is_some_and(|info| info.route_mtu != Some(1280))
                {
                    self.endpoint.set_route_mtu(now, cid, Some(1280))?;
                }
                self.push_connection_options(cid, (tos, discover, None, tuple.local, ports::Binding::Bound));
            }
            let state = self.endpoint.state(cid);
            if (matches!(state, Ok(State::Established | State::CloseWait))
                || (state == Ok(State::SynReceived) && self.endpoint.readable_bytes(cid)? != 0))
                && let Some(p) = self.connection_options.get_mut(&cid)
                && p.2.is_none()
            {
                p.2 = listener_options.map(|p| p.2);
            }
        }
        result
    }
    fn events(&mut self) {
        // First, because room that comes back wakes writers, which are among the events.
        if self.kept_packets.unsettled() {
            self.kept_packets.settle(&mut self.endpoint, ntcp::Taken::default());
        }
        for _ in 0..BUDGET {
            let Some(event) = self.endpoint.next_event() else { break };
            let holder = match &event {
                Event::Acceptable(l) | Event::PassiveError { listener: l, .. } => self.listener_socket(*l),
                Event::Connection(cid, _) => self.connection_socket(*cid),
                Event::RouteAdvice(_) => None,
            };
            if let Event::Connection(cid, e) = &event && e.closed.is_some() && self.detached_waiting.remove(cid) {
                self.detached.push(*cid);
            }
            if let Some(id) = holder {
                self.touch(id);
                if matches!(&event, Event::Connection(_, e) if e.tx_timestamps) { self.stamping.insert(id); }
            }
            if let Some(s) = holder.and_then(|id| self.sockets.get_mut(&id)) {
                match (s.handle, &event) {
                    (Handle::Listener(id), Event::Acceptable(other)) if id == *other => {
                        s.acceptable = true;
                        s.readiness_generations[0] = s.readiness_generations[0].wrapping_add(1);
                    }
                    (Handle::Listener(id), Event::PassiveError { listener, error, .. }) if id == *listener => {
                        s.report_network_error(*error);
                    }
                    (Handle::Connection(id), Event::Connection(other, e)) if id == *other => {
                        s.connected |= e.connected;
                        s.peer_fin |= e.half_closed;
                        if e.readable { s.readiness_generations[0] = s.readiness_generations[0].wrapping_add(1); }
                        if let Some(reason) = e.closed {
                            s.soft_error = 0;
                            s.error = match reason {
                                CloseReason::Reset if !s.connected => ECONNREFUSED,
                                // In CLOSE-WAIT, as Linux's tcp_reset has it.
                                CloseReason::Reset if s.peer_fin && !s.write_shutdown => EPIPE,
                                CloseReason::Reset => ECONNRESET,
                                CloseReason::TimedOut => ETIMEDOUT,
                                CloseReason::Aborted => ECONNABORTED,
                                CloseReason::NetworkError => EHOSTUNREACH,
                                CloseReason::Normal => 0,
                            };
                        } else if let Some(error) = e.network_error {
                            s.report_network_error(error);
                        }
                    }
                    _ => (),
                }
            }
        }
        self.queue_transmitting();
        let mut drain = std::mem::take(&mut self.changed_drain);
        drain.clear();
        std::mem::swap(&mut self.changed, &mut drain);
        for &id in &drain {
            if let Some(s) = self.sockets.get_mut(&id) {
                s.in_changed = false;
                let _ = self.refresh_readiness(id);
            }
        }
        drain.clear();
        self.changed_drain = drain;
        self.queue_transmitting();
    }
    fn release_detached(&mut self) {
        let before = self.detached.len();
        let (endpoint, waiting) = (&mut self.endpoint, &mut self.detached_waiting);
        self.detached.retain(|&id| {
            let terminal = matches!(endpoint.state(id), Ok(State::Closed | State::TimeWait));
            if terminal && !endpoint.is_output_reserved(id) { let _ = endpoint.release(id); false }
            else if terminal || endpoint.state(id).is_err() { true }
            else { waiting.insert(id); false }
        });
        if self.detached.len() < before && !self.pending_dscp_rebinds.is_empty() {
            if let Some(host) = self.host.as_mut() {
                let _ = host.collect(&self.endpoint);
            }
            self.retry_pending_dscp_rebinds();
        }
    }
    pub(super) fn try_rebind_inherited_dscp(
        &mut self,
        cid: ConnectionId,
        wire_tos: u8,
    ) -> std::result::Result<(), ntcp_host::Error> {
        let dscp = wire_tos >> 2;
        let mut result = self
            .host
            .as_mut()
            .expect("host attached")
            .rebind_dscp(&mut self.endpoint, cid, dscp);
        if matches!(result, Err(ntcp_host::Error::Path(ntcp_host::path::Error::Capacity))) {
            let (endpoint, waiting) = (&mut self.endpoint, &mut self.detached_waiting);
            self.detached.retain(|&id| {
                let terminal = matches!(endpoint.state(id), Ok(State::Closed | State::TimeWait));
                if terminal && !endpoint.is_output_reserved(id) { let _ = endpoint.release(id); false }
                else if terminal || endpoint.state(id).is_err() { true }
                else { waiting.insert(id); false }
            });
            let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
            result = self
                .host
                .as_mut()
                .expect("host attached")
                .rebind_dscp(&mut self.endpoint, cid, dscp);
        }
        match result {
            Ok(()) => {
                self.pending_dscp_rebinds.remove(&cid);
                if let Some(p) = self.connection_options.get_mut(&cid) {
                    p.0 = wire_tos;
                }
                if let Some(id) = self.connection_socket(cid)
                    && let Some(s) = self.sockets.get_mut(&id)
                {
                    if self.local.is_ipv4() {
                        s.tos = wire_tos & !3;
                    } else {
                        s.ipv6_tclass = wire_tos;
                    }
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
    pub(super) fn is_tearing_down(&self, cid: ConnectionId) -> bool {
        self.detached.contains(&cid)
            || self.detached_waiting.contains(&cid)
            || self.connection_socket(cid)
                .and_then(|id| self.sockets.get(&id))
                .is_some_and(|s| s.write_shutdown)
            || matches!(
                self.endpoint.state(cid),
                Ok(State::FinWait1 | State::Closing | State::LastAck)
            )
    }
    pub(super) fn retry_pending_dscp_rebinds(&mut self) {
        if self.pending_dscp_rebinds.is_empty() {
            return;
        }
        let pending: Vec<(ConnectionId, u8)> =
            self.pending_dscp_rebinds.iter().map(|(&cid, &tos)| (cid, tos)).collect();
        for (cid, wire_tos) in pending {
            if matches!(
                self.endpoint.state(cid),
                Ok(State::Closed | State::TimeWait) | Err(_)
            ) {
                self.pending_dscp_rebinds.remove(&cid);
                continue;
            }
            let _ = self.try_rebind_inherited_dscp(cid, wire_tos);
        }
    }
    fn queue_transmitting(&mut self) {
        let held = self.egress.iter().flat_map(|e| e.held_owners());
        for cid in self.endpoint.ready_connections().chain(held) {
            if let Some(&id) = self.connection_holders.get(&cid)
                && let Some(s) = self.sockets.get_mut(&id)
                && !s.in_changed
            {
                s.in_changed = true;
                self.changed.push(id);
            }
        }
    }
    fn touch(&mut self, id: u64) {
        if let Some(s) = self.sockets.get_mut(&id) && !s.in_changed {
            s.in_changed = true;
            self.changed.push(id);
        }
    }
    fn touch_all(&mut self) {
        for (&id, s) in &mut self.sockets {
            if !s.in_changed {
                s.in_changed = true;
                self.changed.push(id);
            }
        }
    }
    fn connection_socket(&self, cid: ConnectionId) -> Option<u64> {
        self.connection_holders.get(&cid).copied().filter(|id| self.sockets.get(id).is_some_and(|s| matches!(s.handle, Handle::Connection(c) if c == cid)))
    }
    fn listener_socket(&self, listener: ListenerId) -> Option<u64> {
        self.listener_holders.get(&listener).copied().filter(|id| self.sockets.get(id).is_some_and(|s| matches!(s.handle, Handle::Listener(l) if l == listener)))
    }
    fn hold(&mut self, id: u64, handle: Handle, held: bool) {
        match handle {
            Handle::Connection(cid) if held => { self.connection_holders.insert(cid, id); }
            Handle::Connection(cid) if self.connection_holders.get(&cid) == Some(&id) => { self.connection_holders.remove(&cid); }
            Handle::Listener(l) if held => { self.listener_holders.insert(l, id); }
            Handle::Listener(l) if self.listener_holders.get(&l) == Some(&id) => { self.listener_holders.remove(&l); }
            _ => (),
        }
    }
    fn set_handle(&mut self, id: u64, handle: Handle) {
        let old = std::mem::replace(&mut self.sockets.get_mut(&id).unwrap().handle, handle);
        self.hold(id, old, false);
        self.hold(id, handle, true);
        self.touch(id);
    }
    fn alloc(&mut self, s: Socket) -> Result<i32> {
        if self.next_id > i32::MAX as u64 { return Err(EMFILE); }
        let id = self.next_id;
        self.next_id += 1;
        if let Some(local) = s.local {
            self.port_index.socket(local.port(), s.binding, true);
            self.port_sockets.insert((local.port(), id));
        }
        self.hold(id, s.handle, true);
        self.rx_software += usize::from(s.timestamps.options.flags & crate::timestamping::RX_SOFTWARE != 0);
        self.sockets.insert(id, s);
        self.touch(id);
        self.settle_timestamp_charge(id);
        Ok(id as i32)
    }
    //= https://www.rfc-editor.org/rfc/rfc5927#section-4.2
    //# As discussed in the previous sections, in order to perform any of the attacks described in this document, an attacker would need to guess (or know) the four-tuple that identifies the connection to be attacked. Increasing the port number range used for outgoing TCP connections, and randomizing the port number chosen for each outgoing TCP connection, would make it harder for an attacker to perform any of the attacks discussed in this document.
    //= https://www.rfc-editor.org/rfc/rfc5927#section-4.2
    //# [PORT-RANDOM] recommends that transport protocols randomize the ephemeral ports used by clients, and proposes a number of randomization algorithms.
    fn connect_port(
        &mut self,
        local: IpAddr,
        remote: SocketAddr,
        zone: Option<address_policy::Zone>,
    ) -> Result<u16> {
        let now = self.clock()?;
        let (index, endpoint) = (&self.port_index, &self.endpoint);
        self.ephemeral
            .select(now, local, remote, self.ephemeral_ports.clone(), |port| {
                let local = SocketAddr::new(local, port);
                !index.bound(port)
                    && !index.deferred((local, remote))
                    && !ntcp::ScopedTuple::new(ntcp::Tuple { local, remote }, zone.map(|z| z.link))
                        .is_some_and(|tuple| endpoint.tuple_in_use(tuple))
            })
            .ok_or(EADDRNOTAVAIL)
    }
    fn bind_port(&mut self, reuse: bool) -> Result<u16> {
        self.collect_connection_options();
        let (index, endpoint) = (&self.port_index, &self.endpoint);
        self.ephemeral
            .select_unbound(self.ephemeral_ports.clone(), reuse, |port| !index.used(port) && !endpoint.time_wait_holds_port(port))
            .ok_or(EADDRINUSE)
    }
    fn set_local(&mut self, id: u64, local: SocketAddr, binding: ports::Binding) {
        let s = self.sockets.get_mut(&id).unwrap();
        if let Some(old) = s.local.replace(local) {
            self.port_index.socket(old.port(), s.binding, false);
            self.port_sockets.remove(&(old.port(), id));
        }
        s.binding = binding;
        self.port_index.socket(local.port(), binding, true);
        self.port_sockets.insert((local.port(), id));
    }
    fn sockets_on(&self, port: u16) -> impl Iterator<Item = (u64, &Socket)> + '_ {
        self.port_sockets.range((port, 0)..=(port, u64::MAX)).map(|&(_, id)| (id, &self.sockets[&id]))
    }
    fn push_connection_options(&mut self, cid: ConnectionId, options: ConnectionOptions) {
        self.port_index.connection(options.3.port(), options.4, true);
        self.port_connections.entry(options.3.port()).or_default().insert(cid);
        let prev = self.connection_options.insert(cid, options);
        debug_assert!(prev.is_none(), "one entry per connection");
    }
    fn collect_connection_options(&mut self) {
        let since = self.options_reclaimed;
        let (index, endpoint, options, pending_dscp, ports) = (
            &mut self.port_index,
            &self.endpoint,
            &mut self.connection_options,
            &mut self.pending_dscp_rebinds,
            &mut self.port_connections,
        );
        let mut forget = |cid: ConnectionId, p: &ConnectionOptions| {
            pending_dscp.remove(&cid);
            index.connection(p.3.port(), p.4, false);
            if let Some(users) = ports.get_mut(&p.3.port()) {
                users.remove(&cid);
                if users.is_empty() { ports.remove(&p.3.port()); }
            }
        };
        match reclaimed_since(endpoint, since) {
            Some(reclaimed) => for cid in reclaimed { if let Some(p) = options.remove(&cid) { forget(cid, &p); } },
            None => options.retain(|&cid, p| { let ok = endpoint.connection_exists(cid); if !ok { forget(cid, p); } ok }),
        }
        self.options_reclaimed = self.endpoint.reclaimed();
    }
    fn closed_binding_conflict(
        &self, api: SocketAddr, wire: SocketAddr, only: bool, zone: Option<address_policy::Zone>, reuse: bool,
    ) -> bool {
        let overlaps = |local: SocketAddr, link: Option<ntcp_host::path::LinkId>| {
            zone.zip(link).is_none_or(|(z, l)| z.link == l)
                && address_policy::binding_scopes(api, wire, only).into_iter().flatten().any(|b| address_policy::binding_overlap(b, local))
        };
        let connection = self.port_connections.get(&wire.port()).into_iter().flatten()
            .filter_map(|&cid| Some((cid, self.connection_options.get(&cid)?)))
            .any(|(cid, p)| {
                p.3.port() == wire.port()
                    && self.connection_socket(cid).is_none()
                    && self.endpoint.retained_state(cid).is_ok_and(|s| s != State::Closed)
                    && !(reuse && self.endpoint.reuse_address(cid) == Ok(true))
                    && self.endpoint.retained_scoped_tuple(cid).is_ok_and(|t| overlaps(t.tuple().local, t.zone()))
            });
        self.endpoint.time_wait_binds(wire.port()).any(|(t, tw)| !(reuse && tw) && overlaps(t.tuple().local, t.zone())) || connection
    }
    fn check_handle(&self, handle: Handle) -> Result<()> {
        match handle {
            Handle::Connection(cid) => { self.endpoint.state(cid).map_err(engine)?; }
            Handle::Listener(l) => { self.endpoint.listener_queue_info(l).map_err(engine)?; }
            Handle::Fresh => (),
        }
        Ok(())
    }
    fn apply_handle_opt(
        &mut self,
        handle: Handle,
        on_conn: impl FnOnce(&mut Endpoint, ConnectionId) -> std::result::Result<(), EndpointError>,
    ) -> Result<()> {
        match handle {
            Handle::Connection(cid) => on_conn(&mut self.endpoint, cid).map_err(engine),
            Handle::Listener(l) => self.endpoint.listener_queue_info(l).map(|_| ()).map_err(engine),
            Handle::Fresh => Ok(()),
        }
    }
    //= https://www.rfc-editor.org/rfc/rfc8201#section-1
    //= reason=Setting IPV6_MTU_DISCOVER=IP_PMTUDISC_DONT disables IPv6 PMTUD on the socket and caps outgoing IPv6 TCP packets and IPV6_MTU queries to the 1280-octet IPv6 minimum link MTU without emitting PLPMTUD probes above 1280 octets.
    //# Nodes not implementing Path MTU Discovery must use the IPv6 minimum link MTU defined in [RFC8200] as the maximum packet size. In most cases, this will result in the use of smaller packets than necessary, because most paths have a PMTU greater than the IPv6 minimum link MTU. A node sending packets much smaller than the Path MTU allows is wasting network resources and probably getting suboptimal throughput.
    pub(super) fn sync_ipv6_mtu_discover(
        &mut self,
        cid: ConnectionId,
        discover: i32,
        now: Option<u64>,
    ) -> Result<()> {
        if !self.local.is_ipv6() {
            return Ok(());
        }
        let Some(info) = self.endpoint.path_mtu_info(cid).map_err(engine)? else {
            return Ok(());
        };
        let target = (discover == IP_PMTUDISC_DONT).then_some(1280);
        if info.route_mtu != target {
            let now = match now {
                Some(now) => now,
                None => self.clock()?,
            };
            self.endpoint.set_route_mtu(now, cid, target).map_err(engine)?;
        }
        Ok(())
    }
    fn readable_bytes_for(&self, cid: ConnectionId, state: State) -> Result<usize> {
        if state == State::Closed { self.endpoint.terminal_readable_bytes(cid) } else { self.endpoint.readable_bytes(cid) }
            .map_err(engine)
    }
    fn rollback_connection(&mut self, cid: ConnectionId) {
        self.pending_dscp_rebinds.remove(&cid);
        let _ = self.endpoint.abort(cid);
        let _ = self.endpoint.release(cid);
        let _ = self.collect_paths();
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
    //# However, if a SEND is attempted before the remote socket becomes
    //# specified, an error will be returned.
    fn send_state(&mut self, id: u64, accepted: usize) -> Result<ConnectionId> {
        let s = self.sockets.get_mut(&id).ok_or(EBADF)?;
        let Handle::Connection(cid) = s.handle else { return Err(EPIPE) };
        if s.error != 0 {
            // A partial send returns its byte count. Leave the error for the next caller.
            return Err(if accepted == 0 { core::mem::take(&mut s.error) } else { s.error });
        }
        let state = self.endpoint.state(cid).map_err(engine)?;
        if s.write_shutdown || matches!(state, State::Closed | State::TimeWait) { return Err(EPIPE); }
        if state == State::SynSent || (state == State::SynReceived && !s.connected) { return Err(EAGAIN); }
        Ok(cid)
    }
    #[cfg(test)]
    fn write_timestamp(&mut self, id: u64, bytes: Vec<u8>, flags: i32, override_flags: Option<u32>) -> Result<i32> {
        if let Some(f) = override_flags { self.sockets.get(&id).ok_or(EBADF)?.timestamps.options.per_send(f)?; }
        let cid = self.send_state(id, 0)?;
        if bytes.is_empty() { return Ok(0); }
        let completion = self.reserve_completion(id, true, flags, override_flags)?;
        let n = self.timestamp_write(id, cid, &bytes, flags, override_flags)?;
        let s = self.sockets.get_mut(&id).unwrap();
        if n != 0 && completion {
            let next = s.zc_next;
            if let Some(Completion::ZeroCopy(lo, hi)) = s.completions.back_mut() && extends_completion((*lo, *hi), next) {
                *hi = next;
            } else {
                s.push_completion(Completion::ZeroCopy(next, next));
            }
            s.zc_next = next.wrapping_add(1);
            s.readiness_generations[2] = s.readiness_generations[2].wrapping_add(1);
            s.settle_timestamp_charge(&mut self.timestamp_total);
        }
        Ok(n as i32)
    }
    fn readiness_bits(&self, id: u64) -> Result<i32> {
        let s = self.sockets.get(&id).ok_or(EBADF)?;
        if self.readiness_held(id) { return Ok(0); }
        let mut bits = if s.error != 0 || s.soft_error != 0 || !s.completions.is_empty() { EPOLLERR } else { 0 };
        match s.handle {
            Handle::Fresh => if s.deferred_peer.is_some() { bits |= EPOLLOUT; },
            Handle::Listener(_) => if s.acceptable { bits |= EPOLLIN; },
            Handle::Connection(cid) => {
                let state = self.endpoint.state(cid).map_err(engine)?;
                let eof = s.peer_fin || matches!(state, State::CloseWait | State::Closing | State::LastAck | State::TimeWait | State::Closed);
                let readable = self.readable_bytes_for(cid, state)?;
                if readable != 0 || eof || s.read_shutdown { bits |= EPOLLIN; }
                if eof { bits |= EPOLLRDHUP; }
                if s.write_shutdown || s.error != 0 || matches!(state, State::Closed | State::TimeWait)
                    || ((matches!(state, State::Established | State::CloseWait) || (state == State::SynReceived && s.connected))
                        && self.endpoint.stream_writable(cid, Some(effective_notsent_lowat(s.notsent_lowat, self.socket_policy.notsent_lowat))).map_err(engine)?)
                {
                    bits |= EPOLLOUT;
                }
                if state == State::Closed || (s.write_shutdown && (eof || s.read_shutdown)) { bits |= EPOLLHUP; }
            }
        }
        Ok(bits)
    }
    fn readiness_held(&self, id: u64) -> bool { self.egress.is_some() && self.command_held(id, &Op::Read(0)) }
    fn refresh_readiness(&mut self, id: u64) -> Result<i32> {
        let bits = self.readiness_bits(id)?;
        if self.readiness_held(id) { self.touch(id); }
        let s = self.sockets.get_mut(&id).ok_or(EBADF)?;
        for (i, bit) in socket_options::EDGE_BITS.into_iter().enumerate() {
            if bits & !s.readiness & bit != 0 { s.readiness_generations[i] = s.readiness_generations[i].wrapping_add(1); }
        }
        let changed = bits != s.readiness || s.readiness_generations != s.published;
        (s.readiness, s.published) = (bits, s.readiness_generations);
        if changed { self.log_change(id, bits); }
        Ok(bits)
    }
    fn log_change(&mut self, id: u64, bits: i32) {
        let at = (self.changes % CHANGE_LOG as u64) as usize;
        if at == self.change_log.len() { self.change_log.push((id, bits)); } else { self.change_log[at] = (id, bits); }
        self.changes += 1;
        self.pending.wake(id);
    }
    /// Wakes the epolls that wait for one of the latest changes.
    fn announce(&mut self) {
        let since = std::mem::replace(&mut self.announced, self.changes);
        if (since == self.changes && !bell::has_fresh()) || !bell::watching() { return; }
        if self.changes - since > CHANGE_LOG as u64 { return bell::ring_all(); }
        let logged = (since..self.changes).map(|n| self.change_log[(n % CHANGE_LOG as u64) as usize]);
        bell::announce(logged, |id| self.sockets.get(&id).map_or(0, |s| s.readiness));
    }
    fn ready_changes(&self, since: u64, probe: Vec<u64>) -> Option<Vec<(u64, i32, [u64; 5])>> {
        if self.changes.checked_sub(since)? > CHANGE_LOG as u64 { return None; }
        let logged = (since..self.changes).map(|n| self.change_log[(n % CHANGE_LOG as u64) as usize].0);
        let mut seen = HashSet::new();
        Some(logged.chain(probe).filter(|&id| seen.insert(id)).map(|id| match self.sockets.get(&id) {
            Some(s) => (id, s.readiness, s.readiness_generations),
            None => (id, -1, [0; 5]),
        }).collect())
    }
    fn normalize_fresh_peer<T>(&self, s: &Socket, item: Option<(SocketAddr, T)>) -> Result<Option<(SocketAddr, T)>> {
        if !matches!(s.handle, Handle::Fresh) || s.deferred_peer.is_some() { return Err(EINVAL); }
        let item = item.map(|(p, v)| s.normalize_address(p, self.local, false).map(|p| (p, v))).transpose()?;
        if item.as_ref().is_some_and(|(p, _)| p.port() == 0 || !crate::ip::global_unicast(p.ip())) {
            return Err(EINVAL);
        }
        Ok(item)
    }
    //= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.2
    //# The application only needs to enable the reception of Fast Open requests via a new TCP_FASTOPEN
    //# setsockopt() socket option before listen().
    //= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.2
    //# Traditionally, accept() returns only after a socket is connected. But, for a Fast Open connection,
    //# accept() returns upon receiving a SYN with a valid Fast Open cookie and data, and the data is
    //# available to be read through, e.g., recvmsg(), read().
    //= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.2
    //# The option enables Fast Open on the listener socket. The option value specifies the PendingFastOpenRequests threshold, i.e., the maximum length of pending SYNs with data payload. Once enabled, the TCP implementation will respond with TFO cookies per request.
    fn execute(&mut self, id: u64, op: Op) -> Result<Reply> {
        if let Op::SetDestinationRoute(destination, policy) = op {
            if !crate::ip::global_unicast(destination) || destination.is_ipv4() != self.local.is_ipv4() { return Err(EINVAL); }
            let now = self.clock()?;
            self.endpoint.set_destination_route(now, destination, policy)
                .map_err(|e| if e == EndpointError::OutputReserved { EAGAIN } else { engine(e) })?;
            self.events();
            return Ok(Reply::default());
        }
        if self.command_held(id, &op) { return Err(EAGAIN); }
        let now = self.clock()?;
        self.endpoint.advance_clock(now).map_err(engine)?;
        self.collect_paths()?;
        let result = self.dispatch(id, op);
        let _ = self.refresh_readiness(id);
        result
    }
    fn dispatch(&mut self, id: u64, op: Op) -> Result<Reply> {
        let result = self.dispatch_op(id, op);
        self.touch(id);
        result
    }
    fn dispatch_op(&mut self, id: u64, op: Op) -> Result<Reply> {
        self.prune_child_timeouts();
        let mut out = Reply::default();
        match op {
            Op::SetFastOpenClientEnabled(e) => { self.socket_policy.fast_open_client_enabled = e; return Ok(out); }
            Op::SetFastOpenClientDefaultPolicy(p) => { self.socket_policy.fast_open_client_policy = p; return Ok(out); }
            _ => {}
        }
        self.events();
        if let Op::ReadyChanges(since, probe) = op {
            match self.ready_changes(since, probe) {
                Some(ready) => out.ready = ready,
                None => out.value = 1,
            }
            out.timeout_us = self.changes;
            return Ok(out);
        }
        if let Op::New(flags) | Op::NewDomain(_, flags) = op {
            let domain = if let Op::NewDomain(d, _) = op { d } else { crate::ip::family(self.local) };
            if ![AF_INET, AF_INET6].contains(&domain) || (domain == AF_INET && self.local.is_ipv6()) { return Err(EAFNOSUPPORT); }
            let mut socket = self.fresh_socket(flags);
            (socket.domain, socket.v6only) = (domain, domain == AF_INET6 && self.local.is_ipv6());
            out.value = self.alloc(socket)?;
            return Ok(out);
        }
        let s = self.sockets.get(&id).ok_or(EBADF)?;
        match op {
            Op::SetFastOpenClientPolicy(policy) => {
                let policy = self.normalize_fresh_peer(s, policy)?;
                self.sockets.get_mut(&id).unwrap().client_policy = policy;
            }
            Op::SetFastOpenServerCookie(cred) => {
                let cred = self.normalize_fresh_peer(s, cred)?;
                self.sockets.get_mut(&id).unwrap().server_cookie = cred;
            }
            Op::SetFastOpenReceiveAuthority(listener_socket) => {
                if !matches!(s.handle, Handle::Fresh) || s.deferred_peer.is_some() { return Err(EINVAL); }
                let authority = listener_socket.map(|ls| {
                    let Handle::Listener(l) = self.sockets.get(&ls).ok_or(EBADF)?.handle else { return Err(EINVAL) };
                    let local = s.local.map_or(self.local, |a| if a.ip().is_unspecified() { self.local } else { a.ip() });
                    if s.domain == AF_INET6 && s.v6only && local.is_ipv4() { return Err(EAFNOSUPPORT); }
                    self.endpoint.validate_fast_open_receive_authority(l, local).map_err(engine)?;
                    Ok(l)
                }).transpose()?;
                self.sockets.get_mut(&id).unwrap().receive_authority = authority;
            }
            Op::SetListenerFastOpenEarlyDataPolicy(policy) => {
                let Handle::Listener(l) = s.handle else { return Err(EOPNOTSUPP) };
                self.endpoint.set_listener_fast_open_early_data_policy(l, policy).map_err(engine)?;
            }
            #[cfg(feature = "tfo-linux-cookie")]
            Op::SetFastOpenKey(key) => {
                if s.deferred_peer.is_some() || !matches!(s.handle, Handle::Fresh | Handle::Listener(_)) { return Err(EINVAL); }
                let policy = FastOpenCookiePolicy::LinuxSipHash24(key.clone());
                let now = self.clock()?;
                let handle = self.sockets.get(&id).ok_or(EBADF)?.handle;
                let lease = self.external_fast_open_keys.iter().find(|c| c.key == key).ok_or(EINVAL)?.lease;
                let key = ntcp::FastOpenServerKey::LinuxSipHash24(key);
                if let Handle::Listener(l) = handle {
                    self.endpoint.install_listener_fast_open_key(now, l, key, lease, false).map_err(engine)?;
                } else {
                    self.endpoint.register_fast_open_key(now, key, lease).map_err(engine)?;
                }
                let s = self.sockets.get_mut(&id).unwrap();
                (s.fast_open_cookie_policy, s.fast_open_key_lease) = (Some(policy), Some(lease));
            }
            Op::Bind(mut addr) => {
                let mut local = s.normalize_address(addr, self.local, true)?;
                if !matches!(s.handle, Handle::Fresh) || s.local.is_some() || s.deferred_peer.is_some() { return Err(EINVAL); }
                let zone = self.resolve_zone(addr)?;
                if let SocketAddr::V6(v) = &mut addr { v.set_scope_id(0); }
                let owned = self.ports.iter().any(|p| p.address == local.ip() && zone.is_none_or(|z| p.link() == Some(z.link)) && self.assigned(p));
                if !s.freebind && !owned && !local.ip().is_unspecified() { return Err(EADDRNOTAVAIL); }
                if let Some(auth) = s.receive_authority {
                    let ip = if local.ip().is_unspecified() { self.local } else { local.ip() };
                    self.endpoint.validate_fast_open_receive_authority(auth, ip).map_err(engine)?;
                }
                let (reuse, new_v6only) = (s.reuse, s.v6only);
                if addr.port() == 0 {
                    let port = self.bind_port(reuse)?;
                    addr.set_port(port);
                    local.set_port(port);
                }
                let conflict = self.sockets_on(local.port()).any(|(other, s)| {
                    other != id
                        && !(reuse && s.reuse && matches!(s.handle, Handle::Connection(_)))
                        && s.conflicts_binding(addr, local, new_v6only, zone)
                });
                if conflict || self.closed_binding_conflict(addr, local, new_v6only, zone, reuse) { return Err(EADDRINUSE); }
                self.set_local(id, local, ports::Binding::Bound);
                let s = self.sockets.get_mut(&id).unwrap();
                (s.bound_addr, s.zone) = (Some(addr), zone);
            }
            Op::Listen(backlog) => {
                let backlog = (backlog as u32).min(self.defaults.max_connections as u32) as usize;
                // On a listening socket Linux changes the backlog and nothing else.
                if let Handle::Listener(listener) = s.handle {
                    self.endpoint.set_listener_backlog(listener, backlog).map_err(engine)?;
                    return Ok(out);
                }
                if !matches!(s.handle, Handle::Fresh) || s.deferred_peer.is_some() { return Err(EINVAL); }
                let (fast_open_limit, cookie_policy, cookie_lease) = (s.fast_open_limit, s.fast_open_cookie_policy.clone(), s.fast_open_key_lease);
                let (capacities, locks, app_to, syn_retries, user_mss, hop_limit, dscp, mark) = ((s.send_capacity, s.receive_capacity), (s.send_locked, s.receive_locked), user_timeout_us(s.user_timeout_ms)?, s.syn_retries, s.user_mss, s.wire_hop_limit(self.local, self.defaults.hop_limit), s.wire_tos(self.local) >> 2, s.mark);
                let zone = s.zone.map(|z| z.link);
                let local = match s.local {
                    Some(a) => a,
                    None => {
                        let api = SocketAddr::new(if s.domain == AF_INET6 { std::net::Ipv6Addr::UNSPECIFIED.into() } else { self.local }, 0);
                        let mut local = s.normalize_address(api, self.local, true)?;
                        local.set_port(self.bind_port(s.reuse)?);
                        local
                    }
                };
                let listener = self.endpoint.listen_scoped(local, zone, backlog).map_err(engine)?;
                let setup = (|| -> Result<()> {
                    self.endpoint.set_listener_user_mss(listener, user_mss).map_err(engine)?;
                    self.endpoint.set_listener_hop_limit(listener, hop_limit).map_err(engine)?;
                    self.endpoint.set_listener_dscp(listener, dscp).map_err(engine)?;
                    self.endpoint.set_listener_mark(listener, mark).map_err(engine)?;
                    if locks.0 { self.endpoint.set_listener_send_buffer(listener, capacities.0).map_err(engine)?; }
                    if locks.1 { self.endpoint.set_listener_receive_buffer(listener, capacities.1).map_err(engine)?; }
                    self.endpoint.set_listener_application_timeout(listener, app_to).map_err(engine)?;
                    self.endpoint.set_listener_handshake_retransmission_limit(listener, syn_retries).map_err(engine)?;
                    if self.sockets[&id].timestamps.options.flags != 0 {
                        self.endpoint.set_listener_rx_timestamp_capacity(listener, timestamps::PHASES).map_err(engine)?;
                    }
                    self.endpoint.set_listener_fast_open(listener, fast_open_limit as usize).map_err(engine)?;
                    #[cfg(feature = "tfo-linux-cookie")]
                    {
                        let now = self.clock()?;
                        if let (Some(FastOpenCookiePolicy::LinuxSipHash24(key)), Some(lease)) = (cookie_policy.clone(), cookie_lease) {
                            self.endpoint.install_listener_fast_open_key(now, listener, ntcp::FastOpenServerKey::LinuxSipHash24(key), lease, false).map_err(engine)?;
                        } else {
                            self.endpoint.set_listener_fast_open_cookie_policy(listener, cookie_policy).map_err(engine)?;
                        }
                    }
                    #[cfg(not(feature = "tfo-linux-cookie"))]
                    { let _ = cookie_lease; self.endpoint.set_listener_fast_open_cookie_policy(listener, cookie_policy).map_err(engine)?; }
                    Ok(())
                })();
                if let Err(e) = setup { let _ = self.endpoint.close_listener(listener); return Err(e); }
                self.set_local(id, local, ports::Binding::Bound);
                let s = self.sockets.get_mut(&id).unwrap();
                if s.domain == AF_INET6 && s.bound_addr.is_none() {
                    s.bound_addr = Some(SocketAddr::new(s.api_unspecified(), local.port()));
                }
                self.set_handle(id, Handle::Listener(listener));
            }
            Op::Accept(flags) => {
                let Handle::Listener(listener) = s.handle else { return Err(EINVAL) };
                let mut child = self.fresh_socket(flags);
                let other = s.other_ip_policy(self.local);
                child.set_other_ip_policy(self.local, other.0, other.1);
                (child.domain, child.v6only, child.reuse, child.send_locked, child.receive_locked, child.freebind,
                 child.nodelay, child.cork, child.inq, child.notsent_lowat, child.keepalive, child.idle, child.interval,
                 child.probes, child.user_timeout_ms, child.linger, child.ttl, child.ipv6_unicast_hops,
                 child.recv_tclass, child.recv_pktinfo) =
                    (s.domain, s.v6only, s.reuse, s.send_locked, s.receive_locked, s.freebind, s.nodelay, s.cork, s.inq,
                     s.notsent_lowat, s.keepalive, s.idle, s.interval, s.probes, s.user_timeout_ms, s.linger,
                     s.ttl, s.ipv6_unicast_hops, s.recv_tclass, s.recv_pktinfo);
                let accepted = self.endpoint.accept(listener);
                if matches!(accepted, Err(EndpointError::Connection(Error::WouldBlock))) {
                    self.sockets.get_mut(&id).unwrap().acceptable = false;
                    return Err(EAGAIN);
                }
                let cid = accepted.map_err(engine)?;
                if let Some(wire_tos) = self.pending_dscp_rebinds.get(&cid).copied() {
                    let _ = self.try_rebind_inherited_dscp(cid, wire_tos);
                }
                let setup = (|| -> Result<(i32, SocketAddr)> {
                    (child.send_capacity, child.receive_capacity) = self.endpoint.buffer_capacities(cid).map_err(engine)?;
                    if let Some((_, recv_t, send_t, f)) = self.child_timeouts.remove(&cid) {
                        (child.receive_timeout_us, child.send_timeout_us, child.nodelay, child.cork, child.inq, child.notsent_lowat, child.freebind, child.linger, child.ttl, child.ipv6_unicast_hops, child.recv_tclass, child.recv_pktinfo) =
                            (recv_t, send_t, f.nodelay, f.cork, f.inq, f.notsent_lowat, f.freebind, f.linger, f.ttl, f.ipv6_unicast_hops, f.recv_tclass, f.recv_pktinfo);
                        child.set_other_ip_policy(self.local, f.other_tos, f.other_discover);
                    }
                    let tuple = self.endpoint.tuple(cid).map_err(engine)?;
                    child.user_mss = self.endpoint.user_mss(cid).map_err(engine)?;
                    child.syn_retries = self.endpoint.handshake_retransmission_limit(cid).map_err(engine)?;
                    child.user_timeout_ms = self.endpoint.application_timeout(cid).map_err(engine)?.map_or(0, |us| (us / 1000) as i32);
                    child.mark = self.endpoint.mark(cid).map_err(engine)?;
                    if let Some(p) = self.connection_options.get(&cid) {
                        child.set_wire_ip_policy(self.local, p.0, p.1);
                        child.zerocopy = p.2.unwrap_or(false);
                    }
                    if let Some(opt) = self.child_timestamps.remove(&cid) {
                        self.rx_software_children -= usize::from(opt.flags & crate::timestamping::RX_SOFTWARE != 0);
                        child.timestamps.options = opt;
                    }
                    child.zone = self.connection_zone(cid)?;
                    let peer = address_policy::scoped(child.api_address(tuple.remote), child.zone);
                    (child.handle, child.local, child.connected) = (Handle::Connection(cid), Some(tuple.local), true);
                    child.peer_fin = matches!(self.endpoint.state(cid), Ok(State::CloseWait | State::Closing | State::LastAck | State::TimeWait));
                    apply_options(&mut self.endpoint, self.local, self.defaults.hop_limit, cid, &child)?;
                    self.sync_ipv6_mtu_discover(cid, child.ipv6_discover, None)?;
                    Ok((self.alloc(child)?, peer))
                })();
                match setup {
                    Ok((child_id, peer)) => { (out.value, out.addr) = (child_id, Some(peer)); }
                    Err(e) => { self.rollback_connection(cid); return Err(e); }
                }
            }
            Op::Connect(addr) => {
                let remote = s.normalize_address(addr, self.local, false)?;
                self.check_address(remote)?;
                if !self.check_connect(id)? { return Ok(out); }
                if remote.port() == 0 { return Err(EINVAL); }
                let zone = self.connect_zone(id, addr)?;
                let (local, binding) = self.connect_local(id, remote, zone)?;
                if let Some(auth) = self.sockets[&id].receive_authority {
                    self.endpoint.validate_fast_open_receive_authority(auth, local.ip()).map_err(engine)?;
                }
                if self.sockets[&id].fast_open_connect && self.socket_policy.fast_open_client_enabled {
                    self.endpoint.enable_fast_open().map_err(engine)?;
                    let now = self.clock()?;
                    let socket = &self.sockets[&id];
                    let policy = socket.client_policy_for(remote, self.socket_policy.fast_open_client_policy);
                    if self.endpoint.can_defer_scoped_fast_open(now, local.ip(), remote, zone.map(|z| z.link), socket.server_cookie_for(remote), policy).map_err(engine)? {
                        self.set_local(id, local, binding);
                        self.port_index.defer((local, remote), true);
                        let s = self.sockets.get_mut(&id).unwrap();
                        (s.deferred_peer, s.deferred_client_policy, s.zone) = (Some(remote), Some(policy), zone);
                        return Ok(out);
                    }
                    self.start_connection(id, local, binding, remote, zone, Some(&[]))?;
                } else {
                    self.start_connection(id, local, binding, remote, zone, None)?;
                }
                return Err(EINPROGRESS);
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
            //# If no OPEN precedes this command or the
            //# calling process is not authorized to use this connection, an error is
            //# returned.
            Op::Read(_) | Op::Peek(_) | Op::ReadTo(..) | Op::Readable | Op::Stage(..) | Op::Skip(..) => {
                let cap = match op {
                    Op::Read(cap) | Op::Peek(cap) | Op::ReadTo(cap, ..) | Op::Stage(_, cap) | Op::Skip(cap, _) => cap,
                    _ => 1,
                };
                let peek = !matches!(op, Op::Read(_) | Op::Skip(..));
                let Handle::Connection(cid) = s.handle else {
                    return Err(if s.deferred_peer.is_some() { EAGAIN } else { ENOTCONN });
                };
                if cap == 0 {
                    if let Op::ReadTo(_, flags, _, beside) = op {
                        for b in beside { b.store(0, flags & MSG_PEEK != 0, |op| self.dispatch_op(id, op))?; }
                    }
                    return Ok(out);
                }
                let state = self.endpoint.state(cid).map_err(engine)?;
                let terminal = state == State::Closed;
                let completed_failure = terminal && !s.connected && !s.connect_pending;
                let available = self.readable_bytes_for(cid, state)?;
                // After the peer's FIN the error is for a send, for SO_ERROR and for poll, as on Linux.
                if available == 0 && s.error != 0 && !self.endpoint.stream_state(cid).is_ok_and(|s| s.ended_by_fin()) {
                    return Err(core::mem::take(&mut self.sockets.get_mut(&id).unwrap().error));
                }
                if terminal && !s.connected && available == 0 { return Err(ENOTCONN); }
                if available == 0 && s.read_shutdown {
                    if let Op::ReadTo(_, flags, _, beside) = op {
                        for b in beside { b.store(0, flags & MSG_PEEK != 0, |op| self.dispatch_op(id, op))?; }
                    }
                    return Ok(out);
                }
                let count = cap.min(BYTES).min(available.max(1));
                self.with_copy(|owner, copy| -> Result<()> {
                    let copy = &mut copy[..count];
                    let mut n = 0;
                    loop {
                        let rest = &mut copy[n..];
                        let read = match (peek, terminal) {
                            (true, true) => owner.endpoint.peek_terminal(cid, rest),
                            (true, false) => owner.endpoint.peek(cid, rest),
                            (false, true) => owner.endpoint.read_terminal(cid, rest),
                            (false, false) => owner.endpoint.read(cid, rest),
                        }.map_err(engine)?;
                        n += read;
                        // A new urgent mark can split a prefix already delivered to the program. Only Skip
                        // continues past it, in this same turn, up to the number actually delivered.
                        if n == count || !matches!(op, Op::Skip(..)) || available == 0 { break; }
                        if read == 0 { return Err(EIO); }
                    }
                    out.value = n as i32;
                    let (flags, destinations, beside) = match op {
                        Op::ReadTo(_, flags, destinations, beside) => (flags, destinations, beside),
                        Op::Stage(pipe, _) if n != 0 => {
                            out.value = raw(unsafe { syscall(SYS_write, pipe, copy.as_ptr(), n) })? as i32;
                            return Ok(());
                        }
                        Op::Stage(..) | Op::Skip(..) | Op::Readable => return Ok(()),
                        _ => { out.bytes = copy[..n].to_vec(); return Ok(()); }
                    };
                    let mut at = 0;
                    for (address, cap) in destinations {
                        let count = cap.min(n - at);
                        copy_out(address as *mut u8, &copy[at..at + count])?;
                        at += count;
                        if at == n { break; }
                    }
                    if at != n { return Err(EIO); }
                    let leave = flags & MSG_PEEK != 0 || !beside.is_empty();
                    for b in beside { b.store(n, flags & MSG_PEEK != 0, |op| owner.dispatch_op(id, op))?; }
                    if !leave && n != 0 {
                        let consumed = if terminal { owner.endpoint.read_terminal(cid, &mut copy[..n]) } else { owner.endpoint.read(cid, &mut copy[..n]) }.map_err(engine)?;
                        if consumed != n { return Err(EIO); }
                    }
                    Ok(())
                })?;
                if completed_failure && self.endpoint.terminal_readable_bytes(cid).map_err(engine)? == 0 {
                    self.release_failed_connect(id, cid);
                }
            }
            #[cfg(test)]
            Op::Write(bytes) => { out.value = self.write_timestamp(id, bytes, 0, None)?; }
            #[cfg(test)]
            Op::WriteFlags(bytes, flags) => { out.value = self.write_timestamp(id, bytes, flags, None)?; }
            Op::Transfer { source, staging, offset, count, flags } => {
                out.value = self.transfer_once(id, source, staging, offset, count, flags)?;
            }
            #[cfg(test)]
            Op::Charged => { out.value = self.endpoint.buffer_bytes() as i32; }
            Op::Discard(pipe) => {
                self.with_copy(|_, copy| raw(unsafe { syscall(SYS_read, pipe, copy.as_mut_ptr(), copy.len()) }))?;
            }
            Op::UrgentRemaining => {
                let Handle::Connection(cid) = s.handle else { return Err(ENOTCONN) };
                out.timeout_us = self.endpoint.urgent_remaining(cid).map_err(engine)?;
            }
            Op::Send(sources, flags) => return self.send_once(id, sources, flags, None, None),
            Op::SendTo(sources, flags, dest, stamp) => return self.send_once(id, sources, flags, stamp, dest),
            Op::RxTimestamp(count) => {
                let Handle::Connection(cid) = s.handle else { return Err(ENOTCONN) };
                let flags = s.timestamps.options.flags;
                if let Some(stamp) = self.endpoint.peek_rx_timestamps(cid, count).map_err(engine)? {
                    let ns = |t: Option<ntcp::RxTimestamp>| t.and_then(|t| match t.clock {
                        ntcp::TimestampClock::RealtimeNanoseconds
                        | ntcp::TimestampClock::DeviceTicks { units_per_second: Some(1_000_000_000), .. } => Some(t.value),
                        _ => None,
                    });
                    let sw = (flags & crate::timestamping::SOFTWARE != 0 && (flags & crate::timestamping::OPT_RX_FILTER == 0 || flags & crate::timestamping::RX_SOFTWARE != 0))
                        .then(|| ns(stamp.timestamps.software)).flatten();
                    let hw = (flags & crate::timestamping::RAW_HARDWARE != 0 && (flags & crate::timestamping::OPT_RX_FILTER == 0 || flags & crate::timestamping::RX_HARDWARE != 0))
                        .then(|| ns(stamp.timestamps.hardware)).flatten();
                    if sw.is_some() || hw.is_some() {
                        out.bytes = crate::timestamping::timestamps(sw, hw).to_vec();
                        out.value = if s.timestamps.options.new_abi { 65 } else { 37 };
                    }
                }
            }
            Op::ErrorQueueTo(address) => {
                let p = address as *mut msghdr;
                out.value = match s.completions.front().ok_or(EAGAIN)? {
                    Completion::ZeroCopy(lo, hi) => { copy_completion_family(p, load(p)?, (*lo, *hi), true, s.domain)?; 0 }
                    Completion::SharedZeroCopy(lo, hi, c) => { copy_completion_family(p, load(p)?, (*lo, *hi), *c, s.domain)?; 0 }
                    Completion::Timestamp { stamp, error, payload } => {
                        let opt = s.timestamps.options;
                        let mut reported = *stamp;
                        if opt.flags & crate::timestamping::SOFTWARE == 0 { reported[..16].fill(0); }
                        if opt.flags & crate::timestamping::RAW_HARDWARE == 0 { reported[32..].fill(0); }
                        copy_timestamp_completion(
                            p, load(p)?, if opt.new_abi { 65 } else { 37 },
                            reported.iter().any(|&b| b != 0).then_some(&reported), error, payload, s.domain,
                        )? as i32
                    }
                };
                let s = self.sockets.get_mut(&id).unwrap();
                s.pop_completion();
                s.settle_timestamp_charge(&mut self.timestamp_total);
            }
            Op::Transport(option) | Op::TransportPrefix(option, _) => {
                let req = if let Op::TransportPrefix(_, r) = op { r } else { usize::MAX };
                out.bytes = match s.handle {
                    Handle::Connection(cid) => crate::transport::transport_option_prefix(self.endpoint.transport_info(cid).map_err(engine)?, option, req)?,
                    Handle::Fresh => match s.terminal_transport {
                        Some(info) => crate::transport::transport_option_prefix(info?, option, req)?,
                        None => crate::transport::idle_transport_option(None, option, req)?,
                    },
                    Handle::Listener(l) => crate::transport::idle_transport_option(Some(self.endpoint.listener_queue_info(l).map_err(engine)?), option, req)?,
                };
            }
            Op::Close => {
                match s.handle {
                    Handle::Fresh => (),
                    Handle::Listener(l) => {
                        let stateless_slot = self.find_listener_stateless_egress(l);
                        self.endpoint.close_listener(l).map_err(engine)?;
                        self.clear_listener_stateless_egress(stateless_slot)?;
                        if !self.pending_dscp_rebinds.is_empty() {
                            self.pending_dscp_rebinds.retain(|&cid, _| {
                                !matches!(
                                    self.endpoint.state(cid),
                                    Ok(State::Closed | State::TimeWait) | Err(_)
                                )
                            });
                        }
                    }
                    Handle::Connection(cid) => {
                        let aborts = s.linger.aborts();
                        let terminal = matches!(self.endpoint.state(cid), Ok(State::Closed | State::TimeWait));
                        if terminal {
                            self.pending_dscp_rebinds.remove(&cid);
                        } else {
                            if let Some(wire_tos) = self.pending_dscp_rebinds.get(&cid).copied() {
                                let _ = self.try_rebind_inherited_dscp(cid, wire_tos);
                            }
                            if aborts {
                                self.pending_dscp_rebinds.remove(&cid);
                            }
                        }
                        let _ = self.endpoint.set_fast_open_write_pending(cid, false);
                        let _ = self.endpoint.cancel_tx_timestamps(cid);
                        while matches!(self.endpoint.next_tx_timestamp(cid), Ok(Some(_))) {}
                        let _ = self.endpoint.set_tx_timestamp_capacity(cid, 0);
                        if !terminal {
                            if aborts { let _ = self.endpoint.abort(cid); } else { let _ = self.endpoint.close(cid); }
                        }
                        self.detached.push(cid);
                    }
                }
                self.child_timeouts.retain(|_, (listener, _, _, _)| *listener != id);
                for r in self.pending.remove_socket(id) {
                    let res = r.send.as_ref().filter(|s| s.accepted != 0)
                        .map_or(Err(EBADF), |s| Ok(Reply { value: s.accepted as i32, ..Reply::default() }));
                    let _ = r.reply.send(res);
                }
                let s = self.remove_socket(id).unwrap();
                if let Some(local) = s.local {
                    self.port_index.socket(local.port(), s.binding, false);
                    if let Some(peer) = s.deferred_peer { self.port_index.defer((local, peer), false); }
                }
                self.cancel_unused_backend_timestamps();
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
            //# This command causes the connection specified to be closed.  If the
            //# connection is not open or the calling process is not authorized to
            //# use this connection, an error is returned.
            Op::Shutdown(how) => {
                let Handle::Connection(cid) = s.handle else { return Err(ENOTCONN) };
                if matches!(self.endpoint.state(cid), Ok(State::Closed | State::TimeWait)) { return Err(ENOTCONN); }
                if !(SHUT_RD..=SHUT_RDWR).contains(&how) { return Err(EINVAL); }
                let write_shutdown = s.write_shutdown;
                if how != SHUT_RD {
                    if let Some(wire_tos) = self.pending_dscp_rebinds.get(&cid).copied() {
                        let _ = self.try_rebind_inherited_dscp(cid, wire_tos);
                    }
                    if !write_shutdown {
                        self.endpoint.shutdown(cid).map_err(engine)?;
                    }
                }
                let s = self.sockets.get_mut(&id).unwrap();
                s.read_shutdown |= how != SHUT_WR;
                s.write_shutdown |= how != SHUT_RD;
            }
            Op::Flags(cmd, value) => {
                let s = self.sockets.get_mut(&id).unwrap();
                match cmd {
                    F_GETFL => out.value = O_RDWR | if s.flags & SOCK_NONBLOCK != 0 { O_NONBLOCK } else { 0 },
                    F_SETFL => {
                        if value & !(O_ACCMODE | O_NONBLOCK) != 0 {
                            return Err(EOPNOTSUPP);
                        }
                        self.sockets.get_mut(&id).unwrap().flags =
                            (self.sockets[&id].flags & !SOCK_NONBLOCK) | if value & O_NONBLOCK != 0 { SOCK_NONBLOCK } else { 0 };
                    }
                    _ => return Err(EOPNOTSUPP),
                }
            }
            Op::SetTimeout(send, micros) => {
                let s = self.sockets.get_mut(&id).unwrap();
                if send { s.send_timeout_us = micros; } else { s.receive_timeout_us = micros; }
            }
            Op::GetTimeout(send) => {
                out.timeout_us = if send { s.send_timeout_us } else { s.receive_timeout_us };
            }
            Op::SetLinger(onoff, linger) => {
                let s = self.sockets.get_mut(&id).unwrap();
                s.linger = s.linger.set(onoff, linger);
            }
            Op::GetLinger => {
                out.bytes = s.linger.get().iter().flat_map(|v| v.to_ne_bytes()).collect();
            }
            Op::Set(SOL_SOCKET, name @ (37 | 65), value) => self.timestamp_options(id, name, value as u32)?,
            //= https://www.rfc-editor.org/rfc/rfc3493#section-5.3
            //# When this option is turned on, the socket can be used to send and
            //# receive IPv6 packets only. This is an IPPROTO_IPV6 level option.
            //# This option takes an int value. This is a boolean option. By
            //# default this option is turned off.
            Op::Set(IPPROTO_IPV6, IPV6_V6ONLY, value) if s.domain == AF_INET6 => {
                if !matches!(s.handle, Handle::Fresh) || s.local.is_some() { return Err(EINVAL); }
                self.sockets.get_mut(&id).unwrap().v6only = value != 0;
            }
            Op::Set(IPPROTO_IP, name, _) if self.local.is_ipv6() && name != IP_FREEBIND => return Err(ENOPROTOOPT),
            Op::Set(IPPROTO_IPV6, _, _) if s.domain != AF_INET6 => return Err(ENOPROTOOPT),
            Op::Set(level, name, value) => {
                //= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
                //# To specify the outgoing traffic class value, just specify
                //# the control information as ancillary data for sendmsg() or
                //# using setsockopt(). Just like the hop limit value, the
                //# interpretation of the integer traffic class value is
                //# x < -1: return an error of EINVAL
                //# x == -1: use kernel default
                //# 0 <= x <= 255: use x
                //# x >= 256: return an error of EINVAL
                //= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
                //# In order to clear a sticky IPV6_TCLASS option the application
                //# can specify -1 as the value.
                let value = if (level, name) == (IPPROTO_IPV6, IPV6_TCLASS) {
                    if !(-1..=255).contains(&value) { return Err(EINVAL); }
                    value.max(0)
                } else {
                    value
                };
                let (handle, deferred) = (s.handle, s.deferred_peer.is_some());
                match (level, name) {
                    (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                        let (size, send) = (socket_buffer_size(name, value), name == SO_SNDBUF);
                        match handle {
                            Handle::Connection(cid) if send => self.endpoint.set_send_buffer(cid, size).map_err(engine)?,
                            Handle::Connection(cid) => self.endpoint.set_receive_buffer(cid, size).map_err(engine)?,
                            Handle::Listener(l) if send => self.endpoint.set_listener_send_buffer(l, size).map_err(engine)?,
                            Handle::Listener(l) => self.endpoint.set_listener_receive_buffer(l, size).map_err(engine)?,
                            Handle::Fresh => (),
                        }
                        let s = self.sockets.get_mut(&id).unwrap();
                        if send { (s.send_capacity, s.send_locked) = (size, true); }
                        else { (s.receive_capacity, s.receive_locked) = (size, true); }
                    }
                    (SOL_SOCKET, SO_MARK) => {
                        if value != 0 && !self.packet_mark_supported() { return Err(EOPNOTSUPP); }
                        self.check_handle(handle)?;
                        self.set_backend_mark(value as u32).map_err(|e| e.raw_os_error().unwrap_or(EOPNOTSUPP))?;
                        match handle {
                            Handle::Connection(cid) => self.endpoint.set_mark(cid, value as u32).map_err(engine)?,
                            Handle::Listener(l) => self.endpoint.set_listener_mark(l, value as u32).map_err(engine)?,
                            Handle::Fresh => (),
                        }
                        self.sockets.get_mut(&id).unwrap().mark = value as u32;
                    }
                    (SOL_SOCKET, SO_REUSEADDR) => {
                        self.apply_handle_opt(handle, |ep, cid| ep.set_reuse_address(cid, value != 0))?;
                        self.sockets.get_mut(&id).unwrap().reuse = value != 0;
                    }
                    (SOL_SOCKET, SO_KEEPALIVE) | (IPPROTO_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT) => {
                        let (mut ka, mut idle, mut intv, mut probes) = (s.keepalive, s.idle, s.interval, s.probes);
                        match (level, name) {
                            (SOL_SOCKET, SO_KEEPALIVE) => ka = value != 0,
                            (IPPROTO_TCP, TCP_KEEPIDLE) if (1..=32767).contains(&value) => idle = value,
                            (IPPROTO_TCP, TCP_KEEPINTVL) if (1..=32767).contains(&value) => intv = value,
                            (IPPROTO_TCP, TCP_KEEPCNT) if (2..=127).contains(&value) => probes = value,
                            _ => return Err(EINVAL),
                        }
                        let cfg = ka.then_some(ntcp::KeepaliveConfig {
                            idle_us: idle as u64 * 1_000_000, interval_us: intv as u64 * 1_000_000,
                            probes: probes as u32, send_garbage: false,
                        });
                        self.apply_handle_opt(handle, |ep, cid| ep.set_keepalive(cid, cfg))?;
                        let s = self.sockets.get_mut(&id).unwrap();
                        (s.keepalive, s.idle, s.interval, s.probes) = (ka, idle, intv, probes);
                    }
                    (SOL_SOCKET, SO_ZEROCOPY) => {
                        if !(0..=1).contains(&value) { return Err(EINVAL); }
                        self.check_handle(handle)?;
                        self.sockets.get_mut(&id).unwrap().zerocopy = value != 0;
                    }
                    (IPPROTO_IP, IP_FREEBIND) | (IPPROTO_IPV6, IPV6_FREEBIND) => {
                        self.check_handle(handle)?;
                        self.sockets.get_mut(&id).unwrap().freebind = value != 0;
                    }
                    //= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
                    //# There are cases where the kernel needs to control the
                    //# traffic class value and conflicts with the user-specified
                    //# value on the outgoing traffic. An example is an
                    //# implementation of ECN in the kernel, setting 2 bits of the
                    //# traffic class value. In such cases, the kernel should
                    //# override the user-specified value.
                    //= https://www.rfc-editor.org/rfc/rfc3542#section-4.1
                    //# When the application uses setsockopt to specify the
                    //# above options it is expected that TCP will start using
                    //# the new information when sending segments. However,
                    //# TCP may or may not use the new information when
                    //# retransmitting segments that were originally sent
                    //# when the old sticky options were in effect.
                    (IPPROTO_IP, IP_TOS) | (IPPROTO_IPV6, IPV6_TCLASS) => {
                        let applies_to_wire = (level == IPPROTO_IP) == self.local.is_ipv4();
                        if applies_to_wire {
                            let wire_tos = if level == IPPROTO_IP { value as u8 & !3 } else { value as u8 };
                            match handle {
                                Handle::Connection(cid) => {
                                    self.endpoint.state(cid).map_err(engine)?;
                                    self.host.as_mut().expect("host attached").rebind_dscp(&mut self.endpoint, cid, wire_tos >> 2).map_err(host_error)?;
                                    self.pending_dscp_rebinds.remove(&cid);
                                    if let Some(p) = self.connection_options.get_mut(&cid) { p.0 = wire_tos; }
                                }
                                Handle::Listener(l) => { self.endpoint.set_listener_dscp(l, wire_tos >> 2).map_err(engine)?; }
                                Handle::Fresh => (),
                            }
                        } else {
                            self.check_handle(handle)?;
                        }
                        let s = self.sockets.get_mut(&id).unwrap();
                        if level == IPPROTO_IP { s.tos = value as u8 & !3; } else { s.ipv6_tclass = value as u8; }
                    }
                    //= https://www.rfc-editor.org/rfc/rfc3542#section-6.3
                    //# The outgoing hop limit is normally specified with either the
                    //# IPV6_UNICAST_HOPS socket option or the IPV6_MULTICAST_HOPS
                    //# socket option, both of which are described in [RFC-3493].
                    //= https://www.rfc-editor.org/rfc/rfc3493#section-5.1
                    //# When the IPV6_UNICAST_HOPS option is set with setsockopt(), the
                    //# option value given is used as the hop limit for all subsequent
                    //# unicast packets sent via that socket. If the option is not set,
                    //# the system selects a default value.
                    (IPPROTO_IP, IP_TTL) | (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => {
                        let min = if level == IPPROTO_IPV6 { 0 } else { 1 };
                        let parsed = match value {
                            -1 => None,
                            v if (min..=255).contains(&v) => Some(v as u8),
                            _ => return Err(EINVAL),
                        };
                        let applies_to_wire = (level == IPPROTO_IP) == self.local.is_ipv4();
                        let effective = parsed.unwrap_or(self.defaults.hop_limit);
                        if applies_to_wire {
                            match handle {
                                Handle::Connection(cid) => self.endpoint.set_hop_limit(cid, effective).map_err(engine)?,
                                Handle::Listener(l) => self.endpoint.set_listener_hop_limit(l, effective).map_err(engine)?,
                                Handle::Fresh => (),
                            }
                        } else {
                            self.check_handle(handle)?;
                        }
                        let s = self.sockets.get_mut(&id).unwrap();
                        if level == IPPROTO_IP { s.ttl = parsed; } else { s.ipv6_unicast_hops = parsed; }
                    }
                    //= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
                    //# The received traffic class is returned as ancillary data by
                    //# recvmsg() only if the application has enabled the
                    //# IPV6_RECVTCLASS socket option:
                    //#
                    //#     int on = 1;
                    //#     setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS,
                    //#                &on, sizeof(on));
                    //#
                    //# In the cmsghdr structure containing this ancillary data, the
                    //# cmsg_level member will be IPPROTO_IPV6, the cmsg_type member
                    //# will be IPV6_TCLASS, and the first byte of cmsg_data[] will be
                    //# the first byte of the integer traffic class.
                    (IPPROTO_IPV6, IPV6_RECVTCLASS) => {
                        self.check_handle(handle)?;
                        self.sockets.get_mut(&id).unwrap().recv_tclass = value != 0;
                    }
                    //= https://www.rfc-editor.org/rfc/rfc3542#section-6.1
                    //# When the IPV6_RECVPKTINFO socket option is enabled, the
                    //# received interface index is always returned as the ipi6_ifindex
                    //# member of the in6_pktinfo structure.
                    (IPPROTO_IPV6, IPV6_RECVPKTINFO) => {
                        self.check_handle(handle)?;
                        self.sockets.get_mut(&id).unwrap().recv_pktinfo = value != 0;
                    }
                    (IPPROTO_IP, IP_MTU_DISCOVER) | (IPPROTO_IPV6, IPV6_MTU_DISCOVER) => {
                        match value {
                            IP_PMTUDISC_DONT | IP_PMTUDISC_WANT | IP_PMTUDISC_DO => (),
                            3..=5 => return Err(unsupported_option("IP_MTU_DISCOVER: PROBE/INTERFACE/OMIT require route features")),
                            _ => return Err(EINVAL),
                        }
                        self.check_handle(handle)?;
                        if level == IPPROTO_IPV6 && let Handle::Connection(cid) = handle {
                            self.sync_ipv6_mtu_discover(cid, value, None)?;
                        }
                        let s = self.sockets.get_mut(&id).unwrap();
                        if level == IPPROTO_IP { s.discover = value; } else { s.ipv6_discover = value; }
                        let wire_discover = s.wire_discover(self.local);
                        if let Handle::Connection(cid) = handle && let Some(p) = self.connection_options.get_mut(&cid) {
                            p.1 = wire_discover;
                        }
                    }
                    (IPPROTO_TCP, TCP_MAXSEG) => {
                        if value != 0 && !(88..=32767).contains(&value) { return Err(EINVAL); }
                        let mss = (value != 0).then_some(value as u16);
                        match handle {
                            Handle::Connection(cid) => self.endpoint.set_user_mss(cid, mss).map_err(engine)?,
                            Handle::Listener(l) => self.endpoint.set_listener_user_mss(l, mss).map_err(engine)?,
                            Handle::Fresh => (),
                        }
                        self.sockets.get_mut(&id).unwrap().user_mss = mss;
                    }
                    (IPPROTO_TCP, TCP_SYNCNT) => {
                        if !(1..=127).contains(&value) { return Err(EINVAL); }
                        let retries = NonZeroU8::new(value as u8);
                        match handle {
                            Handle::Connection(cid) => self.endpoint.set_handshake_retransmission_limit(cid, retries).map_err(engine)?,
                            Handle::Listener(l) => self.endpoint.set_listener_handshake_retransmission_limit(l, retries).map_err(engine)?,
                            Handle::Fresh => (),
                        }
                        self.sockets.get_mut(&id).unwrap().syn_retries = retries;
                    }
                    (IPPROTO_TCP, TCP_USER_TIMEOUT) => {
                        let timeout = user_timeout_us(value)?;
                        match handle {
                            Handle::Connection(cid) => self.endpoint.set_application_timeout(cid, timeout).map_err(engine)?,
                            Handle::Listener(l) => self.endpoint.set_listener_application_timeout(l, timeout).map_err(engine)?,
                            Handle::Fresh => (),
                        }
                        self.sockets.get_mut(&id).unwrap().user_timeout_ms = value;
                    }
                    (IPPROTO_TCP, TCP_FASTOPEN) => {
                        if value < 0 || !matches!(handle, Handle::Fresh | Handle::Listener(_)) || deferred { return Err(EINVAL); }
                        self.check_handle(handle)?;
                        let limit = value.min(self.defaults.max_connections as i32);
                        if limit != 0 { self.endpoint.enable_fast_open().map_err(engine)?; }
                        if let Handle::Listener(l) = handle { self.endpoint.set_listener_fast_open(l, limit as usize).map_err(engine)?; }
                        self.sockets.get_mut(&id).unwrap().fast_open_limit = limit;
                    }
                    (IPPROTO_TCP, TCP_FASTOPEN_CONNECT) => {
                        if !(0..=1).contains(&value) { return Err(EINVAL); }
                        if !self.socket_policy.fast_open_client_enabled { return Err(EOPNOTSUPP); }
                        if !matches!(handle, Handle::Fresh) || deferred { return Err(EINVAL); }
                        self.sockets.get_mut(&id).unwrap().fast_open_connect = value != 0;
                    }
                    (IPPROTO_TCP, TCP_NODELAY) => {
                        self.apply_handle_opt(handle, |ep, cid| ep.set_nagle(cid, value == 0))?;
                        self.sockets.get_mut(&id).unwrap().nodelay = value != 0;
                    }
                    (IPPROTO_TCP, TCP_CORK) => {
                        self.apply_handle_opt(handle, |ep, cid| ep.set_cork(cid, value != 0))?;
                        self.sockets.get_mut(&id).unwrap().cork = value != 0;
                    }
                    (IPPROTO_TCP, TCP_NOTSENT_LOWAT) => {
                        self.check_handle(handle)?;
                        let prev = self.sockets[&id].notsent_lowat;
                        self.sockets.get_mut(&id).unwrap().notsent_lowat = value as u32;
                        match self.refresh_readiness(id) {
                            Ok(bits) => {
                                if bits & EPOLLOUT != 0 {
                                    let s = self.sockets.get_mut(&id).unwrap();
                                    s.readiness_generations[1] = s.readiness_generations[1].wrapping_add(1);
                                }
                            }
                            Err(e) => {
                                self.sockets.get_mut(&id).unwrap().notsent_lowat = prev;
                                return Err(e);
                            }
                        }
                    }
                    (IPPROTO_TCP, TCP_INQ) => {
                        if !(0..=1).contains(&value) { return Err(EINVAL); }
                        self.check_handle(handle)?;
                        self.sockets.get_mut(&id).unwrap().inq = value != 0;
                    }
                    _ => return Err(ENOPROTOOPT),
                }
            }
            Op::Get(SOL_SOCKET, name @ (37 | 65)) => {
                out.bytes = s.timestamps.options.get(name)?.to_vec();
                out.value = i32::from_ne_bytes(out.bytes[..4].try_into().unwrap());
            }
            Op::Get(IPPROTO_IP, name) if self.local.is_ipv6() && name != IP_FREEBIND => return Err(ENOPROTOOPT),
            Op::Get(IPPROTO_IPV6, _) if s.domain != AF_INET6 => return Err(ENOPROTOOPT),
            Op::Get(level, name) => {
                let s = self.sockets.get_mut(&id).unwrap();
                out.value = match (level, name) {
                    (SOL_SOCKET, SO_TYPE) => SOCK_STREAM,
                    (SOL_SOCKET, SO_DOMAIN) => s.domain,
                    (IPPROTO_IPV6, IPV6_V6ONLY) if s.domain == AF_INET6 => i32::from(s.v6only),
                    (SOL_SOCKET, SO_PROTOCOL) => IPPROTO_TCP,
                    (SOL_SOCKET, SO_ERROR) => if s.error != 0 { core::mem::take(&mut s.error) } else { core::mem::take(&mut s.soft_error) },
                    (SOL_SOCKET, SO_ACCEPTCONN) => i32::from(matches!(s.handle, Handle::Listener(_))),
                    (SOL_SOCKET, SO_MARK) => s.mark as i32,
                    (SOL_SOCKET, SO_REUSEADDR) => s.reuse as i32,
                    (SOL_SOCKET, SO_KEEPALIVE) => s.keepalive as i32,
                    (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                        let (send, recv) = match s.handle {
                            Handle::Connection(cid) => self.endpoint.buffer_capacities(cid).map_err(engine)?,
                            Handle::Fresh => match s.terminal_transport {
                                Some(Ok(info)) => (info.send_capacity, info.receive_capacity),
                                _ => (s.send_capacity, s.receive_capacity),
                            },
                            Handle::Listener(_) => (s.send_capacity, s.receive_capacity),
                        };
                        buffer_memory_from_size(name, if name == SO_SNDBUF { send } else { recv }).min(i32::MAX as usize) as i32
                    }
                    (IPPROTO_TCP, TCP_FASTOPEN) => s.fast_open_limit,
                    (IPPROTO_TCP, TCP_FASTOPEN_CONNECT) => s.fast_open_connect as i32,
                    (IPPROTO_TCP, TCP_MAXSEG) => match s.handle {
                        Handle::Connection(cid) => self.endpoint.transport_info(cid).map_err(engine)?.mss as i32,
                        _ => s.user_mss.map_or(i32::from(self.defaults.connection.mss.min(self.defaults.connection.send_ip_payload_limit - 20)), i32::from),
                    },
                    (IPPROTO_TCP, TCP_NODELAY) => s.nodelay as i32,
                    (IPPROTO_TCP, TCP_CORK) => s.cork as i32,
                    (IPPROTO_TCP, TCP_INQ) => s.inq as i32,
                    (IPPROTO_TCP, TCP_NOTSENT_LOWAT) => s.notsent_lowat as i32,
                    (IPPROTO_TCP, TCP_SYNCNT) => s.syn_retries.map_or(0, |n| i32::from(n.get())),
                    (IPPROTO_TCP, TCP_USER_TIMEOUT) => s.user_timeout_ms,
                    (IPPROTO_IP, IP_FREEBIND) | (IPPROTO_IPV6, IPV6_FREEBIND) => s.freebind as i32,
                    (IPPROTO_IP, IP_TOS) => {
                        if let Handle::Connection(cid) = s.handle
                            && let Some(wire_tos) = self.pending_dscp_rebinds.get(&cid).copied()
                        {
                            let _ = self.try_rebind_inherited_dscp(cid, wire_tos);
                        }
                        self.sockets[&id].tos as i32
                    }
                    //= https://www.rfc-editor.org/rfc/rfc3542#section-4
                    //# Issuing getsockopt() for the above options will return the
                    //# sticky option value i.e., the value set with setsockopt().
                    //= https://www.rfc-editor.org/rfc/rfc3542#section-4
                    //# For the IPV6_TCLASS option, it will return the kernel default
                    //# value.
                    (IPPROTO_IPV6, IPV6_TCLASS) => {
                        if let Handle::Connection(cid) = s.handle
                            && let Some(wire_tos) = self.pending_dscp_rebinds.get(&cid).copied()
                        {
                            let _ = self.try_rebind_inherited_dscp(cid, wire_tos);
                        }
                        self.sockets[&id].ipv6_tclass as i32
                    }
                    (IPPROTO_IP, IP_TTL) => i32::from(s.ttl.unwrap_or(self.defaults.hop_limit)),
                    (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => i32::from(s.ipv6_unicast_hops.unwrap_or(self.defaults.hop_limit)),
                    (IPPROTO_IPV6, IPV6_RECVTCLASS) => i32::from(s.recv_tclass),
                    (IPPROTO_IPV6, IPV6_RECVPKTINFO) => i32::from(s.recv_pktinfo),
                    (IPPROTO_IP, IP_MTU_DISCOVER) => s.discover,
                    (IPPROTO_IPV6, IPV6_MTU_DISCOVER) => s.ipv6_discover,
                    (IPPROTO_IP, IP_MTU) | (IPPROTO_IPV6, IPV6_MTU) => {
                        let Handle::Connection(cid) = s.handle else { return Err(ENOTCONN) };
                        let cap_v6 = level == IPPROTO_IPV6 && self.local.is_ipv6() && s.ipv6_discover == IP_PMTUDISC_DONT;
                        let mtu = self.host().path_mtu_estimate(&self.endpoint, cid)
                            .map_err(|e| match e { ntcp_host::Error::InvalidContext => ENOTCONN, e => host_error(e) })?;
                        (if cap_v6 { mtu.min(1280) } else { mtu }) as i32
                    }
                    (SOL_SOCKET, SO_ZEROCOPY) => s.zerocopy as i32,
                    (IPPROTO_TCP, TCP_KEEPIDLE) => s.idle,
                    (IPPROTO_TCP, TCP_KEEPINTVL) => s.interval,
                    (IPPROTO_TCP, TCP_KEEPCNT) => s.probes,
                    _ => return Err(ENOPROTOOPT),
                };
            }
            Op::GetErrorTo(p, len_ptr, requested) => {
                let err = if s.error != 0 { s.error } else { s.soft_error };
                let bytes = err.to_ne_bytes();
                let n = (requested as usize).min(bytes.len());
                copy_out(p as *mut u8, &bytes[..n])?;
                store(len_ptr as *mut socklen_t, &(n as u32))?;
                let s = self.sockets.get_mut(&id).unwrap();
                if s.error != 0 { s.error = 0; } else { s.soft_error = 0; }
            }
            Op::Name(peer) => {
                let zone = s.zone;
                out.addr = Some(address_policy::scoped(if peer {
                    if let Some(peer) = s.deferred_peer {
                        out.addr = Some(address_policy::scoped(s.api_address(peer), zone));
                        return Ok(out);
                    }
                    let Handle::Connection(cid) = s.handle else { return Err(ENOTCONN) };
                    if !s.connected { return Err(ENOTCONN); }
                    s.api_address(self.endpoint.tuple(cid).map_err(engine)?.remote)
                } else if !matches!(s.handle, Handle::Connection(_)) && s.bound_addr.is_some() {
                    s.bound_addr.unwrap()
                } else {
                    s.local.map(|l| s.api_address(l)).unwrap_or_else(|| SocketAddr::new(s.api_unspecified(), 0))
                }, zone));
            }
            Op::Available => {
                out.value = match s.handle {
                    Handle::Connection(cid) => {
                        let state = self.endpoint.state(cid).map_err(engine)?;
                        self.readable_bytes_for(cid, state)?.min(i32::MAX as usize) as i32
                    }
                    Handle::Fresh => 0,
                    Handle::Listener(_) => return Err(EINVAL),
                };
            }
            Op::Await(events) => {
                if self.refresh_readiness(id)? & (events | EPOLLERR | EPOLLHUP) == 0 { return Err(EAGAIN); }
            }
            Op::Ready => {
                out.value = self.refresh_readiness(id)?;
                out.readiness_generations = self.sockets[&id].readiness_generations;
            }
            Op::Inq(consumed) => {
                let Handle::Connection(cid) = s.handle else { return Err(ENOTCONN) };
                out.timeout_us = u64::from(s.inq);
                if s.inq {
                    let state = self.endpoint.state(cid).map_err(engine)?;
                    out.value = self.readable_bytes_for(cid, state)?
                        .saturating_sub(consumed)
                        .saturating_add(usize::from(s.peer_fin))
                        .min(i32::MAX as usize) as i32;
                }
            }
            Op::RxIpv6Control => {
                let Handle::Connection(cid) = s.handle else { return Err(ENOTCONN) };
                out.value = -1;
                if s.domain == AF_INET6 {
                    let received_tc = self.endpoint.received_traffic_class(cid).map_err(engine)?;
                    if s.recv_tclass
                        && let Some(tc) = received_tc
                    {
                        out.value = i32::from(tc);
                    }
                    if s.recv_pktinfo && received_tc.is_some() {
                        const _: () = assert!(std::mem::size_of::<libc::in6_pktinfo>() == 20);
                        let tuple = self.endpoint.tuple(cid).map_err(engine)?;
                        let addr = match tuple.local.ip() {
                            IpAddr::V6(v6) => v6.octets(),
                            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
                        };
                        let ifindex = self.endpoint.received_link(cid).map_err(engine)?
                            .and_then(|link| self.ports.iter().find(|p| p.link() == Some(link)).map(|p| p.index))
                            .or_else(|| s.zone.map(|z| z.index))
                            .or_else(|| {
                                let link = self.endpoint.managed_path(cid).ok()?.binding.snapshot.key().link();
                                self.ports.iter().find(|p| p.link() == Some(link)).map(|p| p.index)
                            })
                            .or_else(|| self.ports.iter().find(|p| p.address == tuple.local.ip()).map(|p| p.index))
                            .unwrap_or_else(|| self.ports.first().map_or(0, |p| p.index));
                        let mut pkt = [0u8; 20];
                        pkt[..16].copy_from_slice(&addr);
                        pkt[16..20].copy_from_slice(&ifindex.to_ne_bytes());
                        out.bytes = pkt.to_vec();
                    }
                }
            }
            Op::FinishConnect => self.complete_connect(id)?,
            _ => unreachable!(),
        }
        Ok(out)
    }
}

#[cfg(test)]
#[path = "l2_harness.rs"]
mod l2;

#[cfg(test)]
#[path = "l2_contracts_tests.rs"]
mod l2_contracts;

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "runtime_admission_tests.rs"]
mod admission_tests;

#[cfg(test)]
#[path = "runtime_cookie_policy_tests.rs"]
mod cookie_policy_tests;

#[cfg(test)]
#[path = "runtime_ipv6_tests.rs"]
mod ipv6_tests;

#[cfg(test)]
#[path = "runtime_fast_open_tests.rs"]
mod fast_open_tests;

#[cfg(test)]
#[path = "runtime_handshake_error_tests.rs"]
mod handshake_errors;

#[cfg(test)]
#[path = "runtime_icmp_tests.rs"]
mod icmp_tests;

#[cfg(test)]
#[path = "runtime_stateright_tests.rs"]
mod stateright_tests;

#[cfg(test)]
mod syn_cookie_options_limit_tests {
    use super::*;

    fn enc_tcp(ip: ntcp::IpMetadata, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
        let mut buf = vec![0u8; 128];
        let n = ntcp::wire::encode(
            ip,
            ntcp::wire::Header {
                source_port: sport,
                destination_port: dport,
                sequence: seq,
                acknowledgment: ack,
                flags,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &[],
            &[],
            &mut buf,
        )
        .unwrap();
        buf.truncate(n);
        buf
    }

    fn drain_tx(owner: &mut Owner, now: u64) -> Vec<(ntcp::Transmit, ntcp::wire::Header)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let polled = owner.endpoint.poll_transmit(now, &mut buf, BUDGET).unwrap();
            let Some(tx) = polled.packet else { break };
            let hdr = ntcp::wire::parse(tx.ip, &buf[..tx.len]).unwrap().header;
            out.push((tx, hdr));
            if !polled.more_work {
                break;
            }
        }
        out
    }

    #[test]
    fn syn_cookie_emits_at_full_connection_options_limit_and_enforces_cap() {
        let local = Ipv4Addr::new(10, 73, 0, 9);
        let peer = Ipv4Addr::new(10, 73, 0, 2);
        let ip = ntcp::IpMetadata { source: IpAddr::V4(peer), destination: IpAddr::V4(local) };

        // --- Subcase 1: SynCookies::Always at full connection_options capacity ---
        {
            let mut cfg = SocketConfig::new("test", local, 128 << 20).tcp;
            cfg.max_connections = 2;
            cfg.syn_cookies = ntcp::SynCookies::Always;
            cfg.connection.timestamps = false;
            let mut o = Owner::with_config(local, (local, 24), [7; 32], None, cfg).unwrap();
            o.test_now = Some(1_000);
            let l = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
            o.execute(l, Op::Bind(SocketAddr::new(IpAddr::V4(local), 8080))).unwrap();
            o.execute(l, Op::Listen(4)).unwrap();

            // Complete 2 connections to fill `connection_options` to `options_limit() == 2`.
            let mut active = Vec::new();
            for i in 0..2u16 {
                let sport = 40_000 + i;
                let t_syn = 1_000 + u64::from(i) * 200;
                let t_ack = t_syn + 100;
                let syn = enc_tcp(ip, sport, 8080, 1_000 + u32::from(i) * 100, 0, ntcp::wire::SYN);
                assert_eq!(
                    o.input_stamped(t_syn, ip, 0, &syn, Default::default()).unwrap(),
                    ntcp::InputDisposition::Processed
                );
                let sa = drain_tx(&mut o, t_syn);
                assert_eq!(sa.len(), 1);
                assert!(sa[0].0.connection.is_none());
                let ack = enc_tcp(
                    ip,
                    sport,
                    8080,
                    1_001 + u32::from(i) * 100,
                    sa[0].1.sequence.wrapping_add(1),
                    ntcp::wire::ACK,
                );
                assert_eq!(
                    o.input_stamped(t_ack, ip, 0, &ack, Default::default()).unwrap(),
                    ntcp::InputDisposition::Processed
                );
                o.test_now = Some(t_ack);
                let fd = o.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                active.push(fd);
            }
            assert_eq!(o.connection_options.len(), o.options_limit());

            // 3rd SYN at full connection_options capacity MUST emit stateless cookie SYN-ACK!
            let syn3 = enc_tcp(ip, 40_002, 8080, 3_000, 0, ntcp::wire::SYN);
            assert_eq!(
                o.input_stamped(2_000, ip, 0, &syn3, Default::default()).unwrap(),
                ntcp::InputDisposition::Processed
            );
            let sa3 = drain_tx(&mut o, 2_000);
            assert_eq!(sa3.len(), 1, "Always mode must emit stateless cookie SYN-ACK at full options_limit");
            assert!(sa3[0].0.connection.is_none());
            assert_eq!(sa3[0].1.flags & (ntcp::wire::SYN | ntcp::wire::ACK), ntcp::wire::SYN | ntcp::wire::ACK);
            assert_eq!(o.connection_options.len(), o.options_limit());

            // 3rd-leg cookie ACK while table is still full must NOT exceed options_limit().
            let ack3 = enc_tcp(ip, 40_002, 8080, 3_001, sa3[0].1.sequence.wrapping_add(1), ntcp::wire::ACK);
            assert_eq!(
                o.input_stamped(2_100, ip, 0, &ack3, Default::default()).unwrap(),
                ntcp::InputDisposition::Dropped
            );
            assert_eq!(o.connection_options.len(), o.options_limit());

            // Reset & close one active connection -> slot frees up -> retried cookie ACK succeeds!
            let Handle::Connection(cid0) = o.sockets[&active[0]].handle else { panic!() };
            o.endpoint.abort(cid0).unwrap();
            let _ = drain_tx(&mut o, 2_200);
            o.test_now = Some(2_200);
            o.execute(active[0], Op::Close).unwrap();
            o.release_detached();
            o.collect_connection_options();
            assert_eq!(o.connection_options.len(), 1);

            assert_eq!(
                o.input_stamped(2_300, ip, 0, &ack3, Default::default()).unwrap(),
                ntcp::InputDisposition::Processed
            );
            assert_eq!(o.connection_options.len(), o.options_limit());
            o.test_now = Some(2_300);
            let fd3 = o.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            let Handle::Connection(cid3) = o.sockets[&fd3].handle else { panic!() };
            assert_eq!(o.endpoint.state(cid3), Ok(State::Established));
        }

        // --- Subcase 2: SynCookies::Overflow at full SYN queue + full connection_options ---
        {
            let mut cfg = SocketConfig::new("test", local, 128 << 20).tcp;
            cfg.max_connections = 2;
            cfg.syn_cookies = ntcp::SynCookies::Overflow;
            cfg.connection.timestamps = false;
            let mut o = Owner::with_config(local, (local, 24), [8; 32], None, cfg).unwrap();
            o.test_now = Some(1_000);
            let l = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
            o.execute(l, Op::Bind(SocketAddr::new(IpAddr::V4(local), 8080))).unwrap();
            // backlog = 1 -> SYN queue holds backlog + 1 = 2 SYN-RCVD children == max_connections!
            o.execute(l, Op::Listen(1)).unwrap();

            for i in 0..2u16 {
                let syn = enc_tcp(ip, 41_000 + i, 8080, 5_000 + u32::from(i) * 100, 0, ntcp::wire::SYN);
                assert_eq!(
                    o.input_stamped(1_000, ip, 0, &syn, Default::default()).unwrap(),
                    ntcp::InputDisposition::Processed
                );
                let sa = drain_tx(&mut o, 1_000);
                assert_eq!(sa.len(), 1);
                assert!(sa[0].0.connection.is_some());
            }
            assert_eq!(o.connection_options.len(), o.options_limit());

            // 3rd SYN overflows SYN queue at full options_limit -> MUST emit stateless cookie SYN-ACK!
            let syn3 = enc_tcp(ip, 41_002, 8080, 7_000, 0, ntcp::wire::SYN);
            assert_eq!(
                o.input_stamped(2_000, ip, 0, &syn3, Default::default()).unwrap(),
                ntcp::InputDisposition::Processed
            );
            let sa3 = drain_tx(&mut o, 2_000);
            assert_eq!(sa3.len(), 1, "Overflow mode must emit stateless cookie SYN-ACK at full options_limit");
            assert!(sa3[0].0.connection.is_none());
            assert_eq!(o.connection_options.len(), o.options_limit());

            // Also verify cookie supersede at full options_limit never exceeds options_limit():
            // reset filler 0, send retried syn3 -> fills slot 0 with stateful SYN-RCVD (2/2 full),
            // then deliver delayed cookie ACK for syn3 -> supersedes slot 0 while keeping len == 2!
            let rst0 = enc_tcp(ip, 41_000, 8080, 5_001, 0, ntcp::wire::RST);
            o.input_stamped(2_100, ip, 0, &rst0, Default::default()).unwrap();
            let _ = drain_tx(&mut o, 2_100);
            assert_eq!(
                o.input_stamped(2_200, ip, 0, &syn3, Default::default()).unwrap(),
                ntcp::InputDisposition::Processed
            );
            let sa3_stateful = drain_tx(&mut o, 2_200);
            assert!(sa3_stateful[0].0.connection.is_some());
            assert_eq!(o.connection_options.len(), o.options_limit());

            let ack3 = enc_tcp(ip, 41_002, 8080, 7_001, sa3[0].1.sequence.wrapping_add(1), ntcp::wire::ACK);
            assert_eq!(
                o.input_stamped(2_300, ip, 0, &ack3, Default::default()).unwrap(),
                ntcp::InputDisposition::Processed
            );
            assert_eq!(o.connection_options.len(), o.options_limit());
            o.test_now = Some(2_300);
            let fd3 = o.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            let Handle::Connection(cid3) = o.sockets[&fd3].handle else { panic!() };
            assert_eq!(o.endpoint.state(cid3), Ok(State::Established));
        }

        // --- Subcase 3: SynCookies::Off at full options_limit still returns LimitReached ---
        {
            let mut cfg = SocketConfig::new("test", local, 128 << 20).tcp;
            cfg.max_connections = 1;
            cfg.syn_cookies = ntcp::SynCookies::Off;
            cfg.connection.timestamps = false;
            let mut o = Owner::with_config(local, (local, 24), [9; 32], None, cfg).unwrap();
            o.test_now = Some(1_000);
            let l = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
            o.execute(l, Op::Bind(SocketAddr::new(IpAddr::V4(local), 8080))).unwrap();
            o.execute(l, Op::Listen(1)).unwrap();

            let syn1 = enc_tcp(ip, 42_000, 8080, 1_000, 0, ntcp::wire::SYN);
            o.input_stamped(1_000, ip, 0, &syn1, Default::default()).unwrap();
            let _ = drain_tx(&mut o, 1_000);
            assert_eq!(o.connection_options.len(), o.options_limit());

            let syn2 = enc_tcp(ip, 42_001, 8080, 2_000, 0, ntcp::wire::SYN);
            assert_eq!(
                o.input_stamped(2_000, ip, 0, &syn2, Default::default()),
                Err(EndpointError::LimitReached.into())
            );
        }
    }
}

#[path = "runtime_address.rs"]
mod address_policy;
