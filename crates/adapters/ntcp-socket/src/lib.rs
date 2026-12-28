// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! Linux socket interposition over ntcp.
//!
//! ntcp runs inside the process. What the peer has not acknowledged when the process ends is lost,
//! also after `close()` and a normal exit, and likewise with `_exit()`, a signal or a crash. On Linux
//! the kernel would go on sending. A program that must not lose its last data sets `SO_LINGER` with a
//! positive time: `close()` then waits until the peer has acknowledged everything or the time is over.
//! As on Linux its result doesn't tell which of the two it was.
#![cfg(target_os = "linux")]
#![allow(clippy::missing_safety_doc)]
use libc::*;
use std::{
    cell::Cell,
    collections::BTreeMap,
    ffi::CStr,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicI32, Ordering},
    },
};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
macro_rules! boundary_entry {
    ($name:ident, $target:literal, ($($arg:ident: $ty:ty),*) -> $ret:ty) => {
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn $name($($arg: $ty),*) -> $ret {
            #[cfg(target_arch = "x86_64")]
            core::arch::naked_asm!(concat!("jmp ", $target));
            #[cfg(target_arch = "aarch64")]
            core::arch::naked_asm!(concat!("b ", $target));
        }
    };
}

mod bell;
mod config;
mod fd_table;
mod ip;
pub use config::{Backend, IoConfig, PortConfig, SegmentRoute, SocketConfig, SocketPolicy};
#[cfg(feature = "tfo-linux-cookie")]
pub use config::ConfiguredFastOpenKey;
#[cfg(feature = "tfo-linux-cookie")]
pub use ntcp::LinuxSipHash24Key;
pub use ntcp::wire::FastOpenCookie;
pub use ntcp::{FastOpenClientPolicy, FastOpenCookiePolicy, FastOpenEarlyDataPolicy, RoutePolicy};
mod file_transfer;
mod readiness;
mod runtime;
mod zerocopy;
pub use ntcp_io::Payload;
pub use zerocopy::RegisteredPayload;
mod socket_options;
mod stdio;
mod timestamping;
mod transport;
mod waiter;
use fd_table::FdTable;
use runtime::{Op, Reply, Runtime};
use waiter::{Answer, Waiter};
type Result<T> = std::result::Result<T, i32>;
thread_local! {
    #[cfg(test)]
    static IN_MEMORY_SOCKET: Cell<bool> = const { Cell::new(false) };
    static INTERNAL: Cell<bool> = const { Cell::new(false) };
    static DEPTH: Cell<usize> = const { Cell::new(0) };
    static NATIVE_MUTATION: Cell<usize> = const { Cell::new(0) };
}
#[cfg(test)]
fn in_memory_socket() -> bool { IN_MEMORY_SOCKET.with(Cell::get) }
#[cfg(not(test))]
const fn in_memory_socket() -> bool { false }
unsafe extern "C" {
    fn ntcp_set_internal(value: i32);
    fn __chk_fail() -> !;
}
fn set_internal(value: bool) -> bool {
    unsafe { ntcp_set_internal(value as i32) };
    INTERNAL.with(|v| v.replace(value))
}
static PID: AtomicI32 = AtomicI32::new(0);
static RUNTIME: OnceLock<Result<Runtime>> = OnceLock::new();
static SOCKET_FDS: FdTable = FdTable::new();
fn inherited(fds: &FdTable, fd: i32) -> bool { fds.contains(fd) }
fn reserve_fd(fds: &FdTable, fd: i32) -> Result<usize> { fds.reserve(fd) }
static TOKENS: Mutex<Tokens> = Mutex::new(Tokens::new());

struct Tokens {
    by_fd: BTreeMap<i32, Token>,
    aliases: std::collections::BTreeSet<(u64, i32)>,
}
impl Tokens {
    const fn new() -> Self {
        Self { by_fd: BTreeMap::new(), aliases: std::collections::BTreeSet::new() }
    }
    fn get(&self, fd: &i32) -> Option<&Token> { self.by_fd.get(fd) }
    fn get_mut(&mut self, fd: &i32) -> Option<&mut Token> { self.by_fd.get_mut(fd) }
    fn insert(&mut self, fd: i32, t: Token) -> Option<Token> {
        self.aliases.insert((t.id, fd));
        let old = self.by_fd.insert(fd, t)?;
        if old.id != self.by_fd[&fd].id {
            self.aliases.remove(&(old.id, fd));
        }
        Some(old)
    }
    fn remove(&mut self, fd: &i32) -> Option<Token> {
        let t = self.by_fd.remove(fd)?;
        self.aliases.remove(&(t.id, *fd));
        Some(t)
    }
    fn of(&self, id: u64) -> impl Iterator<Item = (i32, &Token)> + '_ {
        self.aliases.range((id, i32::MIN)..=(id, i32::MAX)).map(|&(_, fd)| (fd, &self.by_fd[&fd]))
    }
    fn holds(&self, id: u64) -> bool { self.of(id).next().is_some() }
}

static FD_MUTATION: AtomicI32 = AtomicI32::new(0);
struct NativeMutation;
impl NativeMutation {
    fn enter() -> Option<Self> {
        NATIVE_MUTATION.with(|d| d.set(d.get() + 1));
        if child() { return Some(Self); }
        let mut n = FD_MUTATION.load(Ordering::Acquire);
        while n >= 0 {
            match FD_MUTATION.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self),
                Err(v) => n = v,
            }
        }
        NATIVE_MUTATION.with(|d| d.set(d.get() - 1));
        None
    }
}
impl Drop for NativeMutation {
    fn drop(&mut self) {
        if !child() { FD_MUTATION.fetch_sub(1, Ordering::Release); }
        NATIVE_MUTATION.with(|d| d.set(d.get() - 1));
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_boundary_native_enter() -> i32 {
    match NativeMutation::enter() {
        Some(guard) => {
            std::mem::forget(guard);
            #[cfg(test)]
            run_hook(&NATIVE_CLOSE_ENTERED);
            1
        }
        None => 0,
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_boundary_native_exit() { drop(NativeMutation); }

struct Mutation;
impl Mutation {
    fn enter() -> Self {
        while FD_MUTATION.compare_exchange(0, -1, Ordering::AcqRel, Ordering::Acquire).is_err() {
            std::hint::spin_loop();
        }
        Self
    }
}
impl Drop for Mutation {
    fn drop(&mut self) { FD_MUTATION.store(0, Ordering::Release); }
}
fn mutation_context() -> Result<()> {
    if DEPTH.with(Cell::get) > 1 || INTERNAL.with(Cell::get) || NATIVE_MUTATION.with(Cell::get) != 0 {
        Err(EDEADLK)
    } else if child() {
        Err(EOWNERDEAD)
    } else {
        Ok(())
    }
}
#[cfg(test)]
fn run_hook(hook: &'static std::thread::LocalKey<std::cell::RefCell<Option<Box<dyn FnOnce()>>>>) {
    if let Some(cb) = hook.with(|h| h.borrow_mut().take()) { cb(); }
}
#[cfg(test)]
thread_local! {
    static NATIVE_CLOSE_ENTERED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static CLOSE_BEFORE_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static DUP_BEFORE_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static DUP_AFTER_MUTATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static READ_TO_BEFORE_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static BEFORE_SKIP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static DUP_AFTER_KERNEL: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
trait ChildTest { fn child_passed(&mut self) -> bool; }
#[cfg(test)]
impl ChildTest for std::process::Command {
    fn child_passed(&mut self) -> bool {
        let output = self.output().unwrap();
        if !output.status.success() {
            let quote = |b: &[u8]| String::from_utf8_lossy(b).lines().map(|l| format!("| {l}\n")).collect::<String>();
            eprintln!("child {self:?}: {}\n--- child stdout\n{}--- child stderr\n{}",
                output.status, quote(&output.stdout), quote(&output.stderr));
        }
        output.status.success()
    }
}
#[cfg(test)]
struct TestDir(std::path::PathBuf);
#[cfg(test)]
impl TestDir {
    fn new(name: &str) -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
    fn join(&self, name: &str) -> std::path::PathBuf { self.0.join(name) }
}
#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        if std::thread::panicking() { eprintln!("kept {}", self.0.display()); }
        else { std::fs::remove_dir_all(&self.0).unwrap(); }
    }
}
struct Token {
    slot: Option<usize>,
    id: u64,
    retained: Arc<Retained>,
    dev: dev_t,
    ino: ino_t,
    input: Arc<Input>,
}
/// Shared by all aliases. A two-step read hands the turn to the runtime after delivery.
#[derive(Default)]
pub(crate) struct Input {
    reader: Mutex<()>,
    skipping: AtomicBool,
}
impl Input {
    fn try_lock(&self) -> std::sync::TryLockResult<std::sync::MutexGuard<'_, ()>> {
        let guard = self.reader.try_lock()?;
        if self.skipping.load(Ordering::Acquire) { return Err(std::sync::TryLockError::WouldBlock); }
        Ok(guard)
    }
}
impl Token {
    fn matches(&self, fd: i32) -> bool {
        let mut st: stat = unsafe { std::mem::zeroed() };
        unsafe { syscall(SYS_fstat, fd, &mut st) == 0 && st.st_dev == self.dev && st.st_ino == self.ino }
    }
}
struct Retained(i32);
impl Drop for Retained { fn drop(&mut self) { unsafe { syscall(SYS_close, self.0) }; } }
impl Drop for Token {
    fn drop(&mut self) {
        if let Some(slot) = self.slot { SOCKET_FDS.release(slot); }
    }
}
fn errno() -> i32 { unsafe { *__errno_location() } }
static CONFIG: OnceLock<Result<Option<SocketConfig>>> = OnceLock::new();
fn select_config(explicit: Option<SocketConfig>) -> Result<&'static Option<SocketConfig>> {
    select_config_backend(explicit, None)
}

pub struct EthernetPacketIo {
    pub io: Box<dyn ntcp_io::PacketIo>,
    pub local_mac: [u8; 6],
    pub next_hop_mac: Option<[u8; 6]>,
}
type PacketIoFactory = Box<dyn FnOnce() -> std::io::Result<Vec<EthernetPacketIo>> + Send>;
static PACKET_IO_FACTORY: Mutex<Option<PacketIoFactory>> = Mutex::new(None);

pub fn configure_with_packet_io(
    config: SocketConfig,
    factory: impl FnOnce() -> std::io::Result<EthernetPacketIo> + Send + 'static,
) -> std::io::Result<()> {
    configure_with_packet_ports(config, move || factory().map(|io| vec![io]))
}
fn configure_with_packet_ports(
    config: SocketConfig,
    factory: impl FnOnce() -> std::io::Result<Vec<EthernetPacketIo>> + Send + 'static,
) -> std::io::Result<()> {
    if DEPTH.with(Cell::get) != 0 {
        return Err(std::io::Error::from_raw_os_error(EDEADLK));
    }
    select_config_backend(Some(config), Some(Box::new(factory)))
        .map(|_| ())
        .map_err(std::io::Error::from_raw_os_error)
}
/// Writes `line` to the program's stderr, or drops it if stderr has no room or fails. The program must not
/// notice: a pipe without a reader raises SIGPIPE in this thread, so that is blocked for the write and taken
/// back, unless one was pending before.
fn tell_stderr(line: &str) {
    let (stderr, now) = (STDERR_FILENO, timespec { tv_sec: 0, tv_nsec: 0 });
    let mut room = pollfd { fd: stderr, events: POLLOUT, revents: 0 };
    unsafe {
        let [mut sigpipe, mut mask, mut pending]: [sigset_t; 3] = std::mem::zeroed();
        // A pipe that has room takes up to PIPE_BUF octets without waiting, unless another writer fills it first.
        if syscall(SYS_poll, &mut room, 1, 0) != 1 || room.revents & POLLOUT == 0 { return; }
        sigemptyset(&mut sigpipe);
        sigaddset(&mut sigpipe, SIGPIPE);
        if pthread_sigmask(SIG_BLOCK, &sigpipe, &mut mask) != 0 { return; }
        sigpending(&mut pending);
        let written = syscall(SYS_write, stderr, line.as_ptr(), line.len());
        if written != line.len() as i64 && sigismember(&pending, SIGPIPE) == 0 {
            sigtimedwait(&sigpipe, ptr::null_mut(), &now);
        }
        pthread_sigmask(SIG_SETMASK, &mask, ptr::null_mut());
    }
}
fn select_config_backend(
    explicit: Option<SocketConfig>,
    factory: Option<PacketIoFactory>,
) -> Result<&'static Option<SocketConfig>> {
    if explicit.is_none() && matches!(CONFIG.get(), Some(Ok(None))) {
        return Ok(CONFIG.get().unwrap().as_ref().unwrap());
    }
    mutation_context()?;
    PID.compare_exchange(0, unsafe { syscall(SYS_getpid) as i32 }, Ordering::AcqRel, Ordering::Acquire).ok();
    let configuring = explicit.is_some();
    let mut selected = false;
    let old = set_internal(true);
    let result = CONFIG.get_or_init(|| {
        selected = true;
        catch_unwind(AssertUnwindSafe(|| {
            if let Some(config) = explicit {
                config.validate().map_err(|_| EINVAL)?;
                *PACKET_IO_FACTORY.lock().map_err(|_| EIO)? = factory;
                Ok(Some(config))
            } else {
                std::env::var_os("NTCP_SOCKET_CONFIG")
                    .map(SocketConfig::from_file)
                    .transpose()
                    .map_err(|e| {
                        // The program behind the preload sees only the errno.
                        tell_stderr(&format!("ntcp: NTCP_SOCKET_CONFIG: {e}\n"));
                        e.raw_os_error().unwrap_or(EINVAL)
                    })
            }
        }))
        .unwrap_or(Err(EIO))
    });
    set_internal(old);
    if configuring && !selected { return Err(EALREADY); }
    result.as_ref().map_err(|e| *e)
}
pub fn configure(config: SocketConfig) -> std::io::Result<()> {
    if DEPTH.with(Cell::get) != 0 {
        return Err(std::io::Error::from_raw_os_error(EDEADLK));
    }
    select_config(Some(config)).map(|_| ()).map_err(std::io::Error::from_raw_os_error)
}
fn call_runtime_admin(op: Op) -> std::io::Result<()> {
    let apply = || -> Result<()> {
        mutation_context()?;
        if RUNTIME.get().is_none() {
            match CONFIG.get() {
                Some(Ok(Some(_))) => (),
                Some(Err(e)) => return Err(*e),
                _ => return Err(EINVAL),
            }
        }
        runtime()?.call(0, op)?;
        Ok(())
    };
    apply().map_err(std::io::Error::from_raw_os_error)
}
fn call_fd_admin(fd: i32, op: impl FnOnce() -> Result<Op>) -> std::io::Result<()> {
    (|| -> Result<()> {
        mutation_context()?;
        call(owned(fd)?.ok_or(EOPNOTSUPP)?, op()?)?;
        Ok(())
    })()
    .map_err(std::io::Error::from_raw_os_error)
}
pub fn set_fast_open_client_enabled(enabled: bool) -> std::io::Result<()> {
    call_runtime_admin(Op::SetFastOpenClientEnabled(enabled))
}
pub fn set_fast_open_client_default_policy(policy: FastOpenClientPolicy) -> std::io::Result<()> {
    call_runtime_admin(Op::SetFastOpenClientDefaultPolicy(policy))
}
pub fn set_fast_open_client_policy(fd: i32, policy: Option<(SocketAddr, FastOpenClientPolicy)>) -> std::io::Result<()> {
    call_fd_admin(fd, || Ok(Op::SetFastOpenClientPolicy(policy)))
}
pub fn set_fast_open_server_cookie(fd: i32, credential: Option<(SocketAddr, FastOpenCookie)>) -> std::io::Result<()> {
    call_fd_admin(fd, || Ok(Op::SetFastOpenServerCookie(credential)))
}
pub fn set_fast_open_receive_authority(fd: i32, listener_fd: Option<i32>) -> std::io::Result<()> {
    call_fd_admin(fd, || {
        let listener = listener_fd.map(|fd| owned(fd)?.ok_or(EOPNOTSUPP)).transpose()?;
        Ok(Op::SetFastOpenReceiveAuthority(listener))
    })
}
pub fn set_listener_fast_open_early_data_policy(fd: i32, policy: FastOpenEarlyDataPolicy) -> std::io::Result<()> {
    call_fd_admin(fd, || Ok(Op::SetListenerFastOpenEarlyDataPolicy(policy)))
}
pub fn set_destination_route(destination: impl Into<IpAddr>, policy: Option<RoutePolicy>) -> std::io::Result<()> {
    call_runtime_admin(Op::SetDestinationRoute(destination.into(), policy))
}

fn configured() -> Result<bool> { select_config(None).map(Option::is_some) }
fn child() -> bool {
    let pid = PID.load(Ordering::Acquire);
    pid != 0 && pid != unsafe { syscall(SYS_getpid) as i32 }
}
fn runtime() -> Result<&'static Runtime> {
    if child() { return Err(EOWNERDEAD); }
    PID.compare_exchange(0, unsafe { syscall(SYS_getpid) as i32 }, Ordering::AcqRel, Ordering::Acquire).ok();
    RUNTIME
        .get_or_init(|| {
            let old = set_internal(true);
            let result = catch_unwind(|| {
                let config = CONFIG.get().ok_or(EINVAL)?.as_ref().map_err(|e| *e)?;
                Runtime::start(config.clone().ok_or(EINVAL)?)
            })
            .unwrap_or(Err(EIO));
            set_internal(old);
            result
        })
        .as_ref()
        .map_err(|e| *e)
}
fn owned(fd: i32) -> Result<Option<u64>> {
    // Native signal-handler I/O must not touch TLS, allocate, or acquire a lock.
    if !inherited(&SOCKET_FDS, fd) { return Ok(None); }
    mutation_context()?;
    let mut tokens = TOKENS.lock().map_err(|_| EIO)?;
    if let Some(t) = tokens.get(&fd) {
        if t.matches(fd) { return Ok(Some(t.id)); }
        let last = remove_alias(&mut tokens, fd);
        drop(tokens);
        let _ = finish_close(last);
    }
    Ok(None)
}
fn call(id: u64, op: Op) -> Result<Reply> { runtime()?.call(id, op) }
fn ffi(f: impl FnOnce() -> Result<i64>) -> i64 {
    struct Depth;
    impl Drop for Depth { fn drop(&mut self) { DEPTH.with(|d| d.set(d.get() - 1)); } }
    DEPTH.with(|d| d.set(d.get() + 1));
    let _depth = Depth;
    match catch_unwind(AssertUnwindSafe(f)).unwrap_or(Err(EIO)) {
        Ok(n) => n,
        Err(e) => { unsafe { *__errno_location() = e; } -1 }
    }
}
fn raw(n: c_long) -> Result<i64> { if n < 0 { Err(errno()) } else { Ok(n) } }
fn memory(local: *mut u8, remote: *mut u8, len: usize, write: bool) -> Result<()> {
    if len == 0 { return Ok(()); }
    (remote as usize).checked_add(len).filter(|&n| n <= isize::MAX as usize).ok_or(EFAULT)?;
    let local = iovec { iov_base: local.cast(), iov_len: len };
    let remote = iovec { iov_base: remote.cast(), iov_len: len };
    let n = unsafe {
        syscall(
            if write { SYS_process_vm_writev } else { SYS_process_vm_readv },
            syscall(SYS_getpid), &local, 1usize, &remote, 1usize, 0usize,
        )
    };
    if n < 0 { return Err(errno()); }
    if n as usize != len { return Err(EFAULT); }
    Ok(())
}
fn copy_out(p: *mut u8, bytes: &[u8]) -> Result<()> {
    memory(bytes.as_ptr().cast_mut(), p, bytes.len(), true)
}
fn load<T: Copy>(p: *const T) -> Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    memory(value.as_mut_ptr().cast(), p.cast_mut().cast(), std::mem::size_of::<T>(), false)?;
    Ok(unsafe { value.assume_init() })
}
fn store<T: Copy>(p: *mut T, value: &T) -> Result<()> {
    memory((value as *const T).cast_mut().cast(), p.cast(), std::mem::size_of::<T>(), true)
}
fn load_array<T: Copy>(p: *const T, n: usize, cap: usize) -> Result<Vec<T>> {
    if n > cap { return Err(EINVAL); }
    let len = n.checked_mul(std::mem::size_of::<T>()).ok_or(EINVAL)?;
    let mut out = Vec::<T>::with_capacity(n);
    memory(out.as_mut_ptr().cast(), p.cast_mut().cast(), len, false)?;
    unsafe { out.set_len(n); }
    Ok(out)
}
fn store_array<T: Copy>(p: *mut T, values: &[T]) -> Result<()> {
    memory(values.as_ptr().cast_mut().cast(), p.cast(), std::mem::size_of_val(values), true)
}
fn get_input(fd: i32, id: u64) -> Result<Arc<Input>> {
    Ok(TOKENS.lock().map_err(|_| EIO)?.get(&fd).filter(|t| t.id == id).ok_or(EBADF)?.input.clone())
}
struct ReadTurn<'a> {
    input: &'a Arc<Input>,
    // Drop the guard before restoring signals. A handler may jump out of the call.
    _guard: std::sync::MutexGuard<'a, ()>,
    _signals: Option<readiness::HeldSignals>,
}
fn lock_input<'a>(input: &'a Arc<Input>, id: u64, flags: i32, deadline: &Deadline, two_step: bool) -> Result<ReadTurn<'a>> {
    loop {
        let signals = two_step.then(readiness::HeldSignals::hold).transpose()?;
        match input.try_lock() {
            Ok(guard) => return Ok(ReadTurn { input, _guard: guard, _signals: signals }),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(EIO),
            Err(std::sync::TryLockError::WouldBlock) => (),
        }
        drop(signals);
        if flags & MSG_DONTWAIT != 0 || !blocking(id)? { return Err(EAGAIN); }
        wait_until(id, EPOLLIN, deadline)?;
        std::thread::yield_now();
    }
}
/// What a read stores beside the octets, which it then leaves for `Op::Skip`.
#[derive(Clone, Copy)]
pub(crate) enum Beside {
    /// The peer's address, for `recvfrom`: where it goes, and where its length is.
    Peer(usize, usize),
    /// The address and the control messages, for `recvmsg`: where the header is, and what it was when the call began.
    Message(usize, msghdr),
}
// The caller waits while the runtime uses these addresses.
unsafe impl Send for Beside {}
/// Runs once in the runtime, when it stores something beside the octets.
#[cfg(test)]
static WHILE_STORING: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);
impl Beside {
    /// `ask` answers what `call` would.
    pub(crate) fn store(self, octets: usize, peek: bool, mut ask: impl FnMut(Op) -> Result<Reply>) -> Result<()> {
        #[cfg(test)]
        if let Some(run) = WHILE_STORING.lock().unwrap().take() { run(); }
        let (p, mut m) = match self {
            Self::Peer(addr, len) => return unsafe { output_addr(ask(Op::Name(true))?.addr.unwrap(), addr as *mut _, len as *mut _) },
            Self::Message(p, m) => (p as *mut msghdr, m),
        };
        if !m.msg_name.is_null() {
            unsafe { output_addr(ask(Op::Name(true))?.addr.unwrap(), m.msg_name.cast(), &mut m.msg_namelen)?; }
        }
        let inq = ask(Op::Inq(if peek { 0 } else { octets }))?;
        let stamp = ask(Op::RxTimestamp(octets))?;
        let ipv6 = ask(Op::RxIpv6Control)?;
        copy_recvmsg_control(
            p, m,
            (inq.timeout_us != 0).then_some(inq.value),
            (!stamp.bytes.is_empty()).then_some((stamp.value, &stamp.bytes)),
            (ipv6.value >= 0).then_some(ipv6.value),
            (!ipv6.bytes.is_empty()).then_some(&ipv6.bytes),
        )
    }
}
fn read_to(
    fd: i32,
    id: u64,
    n: usize,
    flags: i32,
    destinations: Vec<(usize, usize)>,
    beside: Vec<Beside>,
) -> Result<i64> {
    let input = get_input(fd, id)?;
    #[cfg(test)]
    run_hook(&READ_TO_BEFORE_LOCK);
    let deadline = Deadline::socket(id, false, flags & MSG_DONTWAIT != 0)?;
    if beside.is_empty() {
        let _turn = lock_input(&input, id, flags, &deadline, false)?;
        return Ok(retry_until(id, Op::ReadTo(n.min(runtime::BYTES), flags, destinations, beside), flags & MSG_DONTWAIT != 0, EPOLLIN, &deadline)?.value as i64);
    }
    loop {
        // A handler may jump out of the call. So the runtime has the program's addresses only while signals are held,
        // and answers such a request at once. The call waits without them.
        let turn = lock_input(&input, id, flags, &deadline, true)?;
        match call(id, Op::ReadTo(n.min(runtime::BYTES), flags, destinations.clone(), beside.clone())) {
            Ok(reply) => {
                if flags & MSG_PEEK == 0 && reply.value != 0 { take_delivered(id, reply.value as usize, turn)?; }
                return Ok(reply.value as i64);
            }
            // Without room for an octet they never wait.
            Err(EAGAIN) if flags & MSG_DONTWAIT == 0 && n != 0 => {
                drop(turn);
                wait_readable(id, &deadline)?;
            }
            Err(error) => return Err(error),
        }
    }
}
/// The runtime may have to wait for output before taking the octets. It owns the turn by the time a
/// signal can jump out of this wait, so the next reader cannot overtake it or be locked out for good.
fn take_delivered(id: u64, octets: usize, turn: ReadTurn<'_>) -> Result<()> {
    #[cfg(test)]
    run_hook(&BEFORE_SKIP);
    let runtime = runtime()?;
    turn.input.skipping.store(true, Ordering::Release);
    let taken = runtime.submit(id, Op::Skip(octets, turn.input.clone()), None)
        .inspect_err(|_| turn.input.skipping.store(false, Ordering::Release))?;
    drop(turn);
    // Fewer if the stream has lost the rest meanwhile.
    taken.recv().unwrap_or(Err(EIO)).map(|_| ())
}
fn token(flags: i32) -> Result<(i32, Token)> {
    let fd = unsafe { syscall(SYS_socket, AF_UNIX, SOCK_STREAM | (flags & (SOCK_NONBLOCK | SOCK_CLOEXEC)), 0) as i32 };
    if fd < 0 { return Err(errno()); }
    let retained = unsafe { syscall(SYS_fcntl, fd, F_DUPFD_CLOEXEC, 0) as i32 };
    let mut st: stat = unsafe { std::mem::zeroed() };
    if retained < 0 || unsafe { syscall(SYS_fstat, fd, &mut st) } < 0 {
        let e = errno();
        unsafe {
            syscall(SYS_close, fd);
            if retained >= 0 { syscall(SYS_close, retained); }
        }
        return Err(e);
    }
    Ok((fd, Token {
        slot: None, id: 0, retained: Arc::new(Retained(retained)),
        dev: st.st_dev, ino: st.st_ino, input: Arc::new(Input::default()),
    }))
}
fn install(fd: i32, mut t: Token, id: u64) -> Result<i64> {
    let result = (|| {
        t.id = id;
        t.slot = Some(reserve_fd(&SOCKET_FDS, fd)?);
        TOKENS.lock().map_err(|_| EIO)?.insert(fd, t);
        Ok(fd as i64)
    })();
    if result.is_err() {
        unsafe { syscall(SYS_close, fd); }
        let _ = call(id, Op::Close);
    }
    result
}
fn blocking(id: u64) -> Result<bool> { Ok(call(id, Op::Flags(F_GETFL, 0))?.value & O_NONBLOCK == 0) }

struct Deadline {
    start: std::time::Instant,
    budget: Option<std::time::Duration>,
}
impl Deadline {
    fn socket(id: u64, send: bool, dontwait: bool) -> Result<Self> {
        let start = std::time::Instant::now();
        let micros = if dontwait { 0 } else { call(id, Op::GetTimeout(send))?.timeout_us };
        Ok(Self { start, budget: (micros != 0).then(|| std::time::Duration::from_micros(micros)) })
    }
    fn left(&self) -> Result<Option<std::time::Duration>> {
        self.budget.map(|b| b.checked_sub(self.start.elapsed()).ok_or(EAGAIN)).transpose()
    }
}
fn wait_until(id: u64, events: i32, deadline: &Deadline) -> Result<()> {
    runtime()?.wait(id, Op::Await(events), deadline.left()?).map(|_| ())
}
/// Until a read has something to answer. EPOLLIN isn't the same: a record in the error queue ends that wait, too.
/// A socket that doesn't block fails with EAGAIN.
fn wait_readable(id: u64, deadline: &Deadline) -> Result<()> {
    runtime()?.wait(id, Op::Readable, deadline.left()?).map(|_| ())
}
fn retry(id: u64, op: Op, dontwait: bool, events: i32) -> Result<Reply> {
    retry_until(id, op, dontwait, events, &Deadline::socket(id, events == EPOLLOUT, dontwait)?)
}
fn retry_until(id: u64, op: Op, dontwait: bool, _events: i32, deadline: &Deadline) -> Result<Reply> {
    if dontwait || !blocking(id)? { return call(id, op); }
    runtime()?.wait(id, op, deadline.left()?)
}
fn maybe_sigpipe(res: &Result<Reply>, flags: i32) {
    if matches!(res, Err(EPIPE)) && flags & MSG_NOSIGNAL == 0 {
        unsafe { syscall(SYS_tgkill, syscall(SYS_getpid), syscall(SYS_gettid), SIGPIPE); }
    }
}
unsafe fn address(p: *const sockaddr, len: socklen_t) -> Result<SocketAddr> {
    if p.is_null() { return Err(EFAULT); }
    if len < 2 { return Err(EINVAL); }
    match load(p.cast::<u16>())? as i32 {
        AF_INET => {
            if (len as usize) < std::mem::size_of::<sockaddr_in>() { return Err(EINVAL); }
            let p = load(p.cast::<sockaddr_in>())?;
            Ok(SocketAddr::new(Ipv4Addr::from(p.sin_addr.s_addr.to_ne_bytes()).into(), u16::from_be(p.sin_port)))
        }
        AF_INET6 => {
            if (len as usize) < std::mem::size_of::<sockaddr_in6>() { return Err(EINVAL); }
            let p = load(p.cast::<sockaddr_in6>())?;
            let addr = std::net::SocketAddrV6::new(
                p.sin6_addr.s6_addr.into(), u16::from_be(p.sin6_port), u32::from_be(p.sin6_flowinfo), p.sin6_scope_id,
            );
            if addr.flowinfo() != 0 { return Err(EOPNOTSUPP); }
            Ok(addr.into())
        }
        _ => Err(EAFNOSUPPORT),
    }
}
unsafe fn send_address(p: *const sockaddr, len: socklen_t, flags: i32) -> Result<SocketAddr> {
    if flags & MSG_FASTOPEN != 0 && len >= 2 && load(p.cast::<u16>())? as i32 == AF_UNSPEC {
        return Err(EOPNOTSUPP);
    }
    unsafe { address(p, len) }
}
unsafe fn output_addr(addr: SocketAddr, p: *mut sockaddr, len: *mut socklen_t) -> Result<()> {
    if p.is_null() { return Ok(()); }
    if len.is_null() { return Err(EFAULT); }
    let mut storage = [0u8; std::mem::size_of::<sockaddr_in6>()];
    let size = match addr {
        SocketAddr::V4(addr) => {
            let a = sockaddr_in {
                sin_family: AF_INET as u16,
                sin_port: addr.port().to_be(),
                sin_addr: in_addr { s_addr: u32::from_ne_bytes(addr.ip().octets()) },
                sin_zero: [0; 8],
            };
            let sz = std::mem::size_of::<sockaddr_in>();
            storage[..sz].copy_from_slice(unsafe { std::slice::from_raw_parts((&a as *const sockaddr_in).cast(), sz) });
            sz
        }
        SocketAddr::V6(addr) => {
            let a = sockaddr_in6 {
                sin6_family: AF_INET6 as u16,
                sin6_port: addr.port().to_be(),
                sin6_flowinfo: addr.flowinfo().to_be(),
                sin6_addr: in6_addr { s6_addr: addr.ip().octets() },
                sin6_scope_id: addr.scope_id(),
            };
            let sz = std::mem::size_of::<sockaddr_in6>();
            storage.copy_from_slice(unsafe { std::slice::from_raw_parts((&a as *const sockaddr_in6).cast(), sz) });
            sz
        }
    };
    let n = (load(len)? as usize).min(size);
    memory(storage.as_mut_ptr(), p.cast(), n, true)?;
    store(len, &(size as u32))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_socket(domain: i32, kind: i32, protocol: i32) -> i32 {
    ffi(|| {
        if INTERNAL.with(Cell::get)
            || ![AF_INET, AF_INET6].contains(&domain)
            || kind & 0xf != SOCK_STREAM
            || !(in_memory_socket() || configured()?)
        {
            return raw(unsafe { syscall(SYS_socket, domain, kind, protocol) });
        }
        mutation_context()?;
        if kind & !(SOCK_NONBLOCK | SOCK_CLOEXEC | 0xf) != 0 { return Err(EINVAL); }
        if ![0, IPPROTO_TCP].contains(&protocol) { return Err(EPROTONOSUPPORT); }
        let rt = runtime()?;
        if domain == AF_INET && rt.family != AF_INET { return Err(EAFNOSUPPORT); }
        let (fd, t) = token(kind)?;
        let op = if domain == rt.family { Op::New(kind) } else { Op::NewDomain(domain, kind) };
        match rt.call(0, op) {
            Ok(reply) => install(fd, t, reply.value as u64),
            Err(e) => { unsafe { syscall(SYS_close, fd); } Err(e) }
        }
    }) as i32
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_bind(fd: i32, p: *const sockaddr, len: socklen_t) -> i32 {
    ffi(|| match owned(fd)? {
        Some(id) => { call(id, Op::Bind(unsafe { address(p, len)? }))?; Ok(0) }
        None => raw(unsafe { syscall(SYS_bind, fd, p, len) }),
    }) as i32
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_listen(fd: i32, backlog: i32) -> i32 {
    ffi(|| match owned(fd)? {
        Some(id) => { call(id, Op::Listen(backlog))?; Ok(0) }
        None => raw(unsafe { syscall(SYS_listen, fd, backlog) }),
    }) as i32
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_accept4(fd: i32, p: *mut sockaddr, len: *mut socklen_t, flags: i32) -> i32 {
    ffi(|| {
        let Some(id) = owned(fd)? else { return raw(unsafe { syscall(SYS_accept4, fd, p, len, flags) }) };
        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 { return Err(EINVAL); }
        if !p.is_null() && len.is_null() { return Err(EFAULT); }
        let (newfd, t) = token(flags)?;
        let reply = match retry(id, Op::Accept(flags), false, EPOLLIN) {
            Ok(r) => r,
            Err(e) => { unsafe { syscall(SYS_close, newfd); } return Err(e); }
        };
        if let Err(e) = unsafe { output_addr(reply.addr.unwrap(), p, len) } {
            unsafe { syscall(SYS_close, newfd); }
            let _ = call(reply.value as u64, Op::Close);
            return Err(e);
        }
        install(newfd, t, reply.value as u64)
    }) as i32
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_accept(fd: i32, p: *mut sockaddr, len: *mut socklen_t) -> i32 {
    unsafe { ntcp_managed_accept4(fd, p, len, 0) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_connect(fd: i32, p: *const sockaddr, len: socklen_t) -> i32 {
    ffi(|| {
        let Some(id) = owned(fd)? else { return raw(unsafe { syscall(SYS_connect, fd, p, len) }) };
        let deadline = Deadline::socket(id, true, false)?;
        let remote = unsafe { address(p, len)? };
        match call(id, Op::Connect(remote)) {
            // EALREADY: another connect has started it and was interrupted or timed out.
            Err(started @ (EINPROGRESS | EALREADY)) if blocking(id)? => retry_until(id, Op::FinishConnect, false, EPOLLOUT, &deadline)
                .map(|_| 0)
                .map_err(|e| if e == EAGAIN { started } else { e }),
            result => result.map(|_| 0),
        }
    }) as i32
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_close(fd: i32) -> i32 {
    if INTERNAL.with(Cell::get) {
        return unsafe { syscall(SYS_close, fd) as i32 };
    }
    if let Some(_native) = NativeMutation::enter()
        && !inherited(&SOCKET_FDS, fd)
        && !readiness::closing_epoll(fd)
    {
        return unsafe { syscall(SYS_close, fd) as i32 };
    }
    ffi(|| {
        mutation_context()?;
        #[cfg(test)]
        run_hook(&CLOSE_BEFORE_LOCK);
        let (closed, last) = {
            let mut tokens = TOKENS.lock().map_err(|_| EIO)?;
            let _mutation = Mutation::enter();
            let closed = raw(unsafe { syscall(SYS_close, fd) });
            let last = remove_alias(&mut tokens, fd);
            readiness::close_epoll(fd)?;
            (closed, last)
        };
        let engine = finish_close(last);
        closed?;
        engine?;
        Ok(0)
    }) as i32
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_shutdown(fd: i32, how: i32) -> i32 {
    ffi(|| match owned(fd)? {
        Some(id) => { call(id, Op::Shutdown(how))?; Ok(0) }
        None => raw(unsafe { syscall(SYS_shutdown, fd, how) }),
    }) as i32
}
unsafe fn name(fd: i32, p: *mut sockaddr, len: *mut socklen_t, peer: bool) -> i32 {
    ffi(|| match owned(fd)? {
        Some(id) => {
            if p.is_null() || len.is_null() { return Err(EFAULT); }
            unsafe { output_addr(call(id, Op::Name(peer))?.addr.unwrap(), p, len)?; }
            Ok(0)
        }
        None => raw(unsafe { syscall(if peer { SYS_getpeername } else { SYS_getsockname }, fd, p, len) }),
    }) as i32
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_getsockname(fd: i32, p: *mut sockaddr, len: *mut socklen_t) -> i32 {
    unsafe { name(fd, p, len, false) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_getpeername(fd: i32, p: *mut sockaddr, len: *mut socklen_t) -> i32 {
    unsafe { name(fd, p, len, true) }
}
unsafe fn transfer(fd: i32, p: *mut c_void, n: usize, flags: i32, write: bool) -> Result<i64> {
    let Some(id) = owned(fd)? else {
        return raw(unsafe {
            if write {
                syscall(SYS_sendto, fd, p, n, flags, ptr::null::<sockaddr>(), 0)
            } else {
                syscall(SYS_recvfrom, fd, p, n, flags, ptr::null_mut::<sockaddr>(), ptr::null_mut::<socklen_t>())
            }
        });
    };
    let allowed = MSG_DONTWAIT | if write { MSG_NOSIGNAL | MSG_ZEROCOPY | MSG_MORE | MSG_EOR | MSG_FASTOPEN } else { MSG_PEEK };
    if flags & !allowed != 0 { return Err(runtime::unsupported_option("send/recv flags")); }
    if !write && n != 0 && p.is_null() { return Err(EFAULT); }
    if n > isize::MAX as usize { return Err(EINVAL); }
    if !write {
        return read_to(fd, id, n, flags, vec![(p as usize, n)], Vec::new());
    }
    let result = retry(id, Op::Send(vec![(p as usize, n)], flags), flags & MSG_DONTWAIT != 0, EPOLLOUT);
    maybe_sigpipe(&result, flags);
    Ok(result?.value as i64)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_send(fd: i32, p: *const c_void, n: usize, flags: i32) -> ssize_t {
    ffi(|| unsafe { transfer(fd, p.cast_mut(), n, flags, true) }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_recv(fd: i32, p: *mut c_void, n: usize, flags: i32) -> ssize_t {
    ffi(|| unsafe { transfer(fd, p, n, flags, false) }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_read(fd: i32, p: *mut c_void, n: usize) -> ssize_t {
    if !inherited(&SOCKET_FDS, fd) { return unsafe { syscall(SYS_read, fd, p, n) as ssize_t }; }
    ffi(|| if owned(fd)?.is_none() { raw(unsafe { syscall(SYS_read, fd, p, n) }) } else { unsafe { transfer(fd, p, n, 0, false) } }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_write(fd: i32, p: *const c_void, n: usize) -> ssize_t {
    if !inherited(&SOCKET_FDS, fd) { return unsafe { syscall(SYS_write, fd, p, n) as ssize_t }; }
    ffi(|| if owned(fd)?.is_none() { raw(unsafe { syscall(SYS_write, fd, p, n) }) } else { unsafe { transfer(fd, p.cast_mut(), n, 0, true) } }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed___read_chk(fd: i32, p: *mut c_void, n: usize, size: usize) -> ssize_t {
    if n > size { unsafe { __chk_fail(); } }
    unsafe { ntcp_managed_read(fd, p, n) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed___recv_chk(fd: i32, p: *mut c_void, n: usize, size: usize, flags: i32) -> ssize_t {
    if n > size { unsafe { __chk_fail(); } }
    unsafe { ntcp_managed_recv(fd, p, n, flags) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed___recvfrom_chk(
    fd: i32, p: *mut c_void, n: usize, size: usize, flags: i32, addr: *mut sockaddr, len: *mut socklen_t,
) -> ssize_t {
    if n > size { unsafe { __chk_fail(); } }
    unsafe { ntcp_managed_recvfrom(fd, p, n, flags, addr, len) }
}

// SPDX-License-Identifier: GPL-2.0-or-later (ported copied zerocopy control ABI)
// The owner copies out and consumes a record in one step, so this needs no input lock:
// a blocked reader holds that lock for as long as it waits.
fn error_queue(id: u64, p: *mut msghdr) -> Result<i64> {
    Ok(call(id, Op::ErrorQueueTo(p as usize))?.value as i64)
}
fn send_timestamp_control(m: &msghdr) -> Result<Option<u32>> {
    let bytes = load_array(m.msg_control.cast::<u8>(), m.msg_controllen, 4096)?;
    let (mut at, mut stamp) = (0, None);
    while bytes.len() - at >= 16 {
        let len = usize::from_ne_bytes(bytes[at..at + 8].try_into().unwrap());
        if len < 16 || len > bytes.len() - at { return Err(EINVAL); }
        let level = i32::from_ne_bytes(bytes[at + 8..at + 12].try_into().unwrap());
        let kind = i32::from_ne_bytes(bytes[at + 12..at + 16].try_into().unwrap());
        if level != SOL_SOCKET || !matches!(kind, 37 | 65) { return Err(EOPNOTSUPP); }
        if len != 20 { return Err(EINVAL); }
        let flags = u32::from_ne_bytes(bytes[at + 16..at + 20].try_into().unwrap());
        timestamping::Options::default().per_send(flags)?;
        stamp = Some(flags);
        let advance = len.next_multiple_of(8);
        if advance > bytes.len() - at { break; }
        at += advance;
    }
    if !bytes.is_empty() && bytes.len() < 16 { return Err(EINVAL); }
    Ok(stamp)
}
fn push_cmsg(m: &mut msghdr, used: &mut usize, level: i32, kind: i32, data: &[u8]) -> Result<()> {
    let (control, n, truncated) = socket_options::cmsg_control(
        m.msg_controllen - *used, !m.msg_control.is_null(), level, kind, data,
    );
    copy_out((m.msg_control as usize + *used) as *mut u8, &control)?;
    *used += n;
    if truncated { m.msg_flags |= MSG_CTRUNC; }
    Ok(())
}
fn errqueue_level_kind(family: i32) -> (i32, i32) {
    if family == AF_INET6 { (SOL_IPV6, IPV6_RECVERR) } else { (SOL_IP, IP_RECVERR) }
}
fn copy_timestamp_completion(
    p: *mut msghdr,
    mut m: msghdr,
    kind: i32,
    stamp: Option<&[u8; 48]>,
    error: &[u8; 32],
    payload: &[u8],
    family: i32,
) -> Result<usize> {
    let mut error = error.to_vec();
    if family == AF_INET6 { error.resize(44, 0); }
    let vectors = load_array(m.msg_iov, m.msg_iovlen, 1024)?;
    let mut copied = 0;
    for v in vectors {
        let n = v.iov_len.min(payload.len() - copied);
        copy_out(v.iov_base.cast(), &payload[copied..copied + n])?;
        copied += n;
        if copied == payload.len() { break; }
    }
    m.msg_flags = MSG_ERRQUEUE | if copied < payload.len() { MSG_TRUNC } else { 0 };
    let mut used = 0;
    if let Some(stamp) = stamp { push_cmsg(&mut m, &mut used, SOL_SOCKET, kind, stamp)?; }
    let (el, ek) = errqueue_level_kind(family);
    push_cmsg(&mut m, &mut used, el, ek, &error)?;
    (m.msg_namelen, m.msg_controllen) = (0, used);
    store(p, &m)?;
    Ok(copied)
}
fn copy_completion_family(p: *mut msghdr, mut m: msghdr, (lo, hi): (u32, u32), copied: bool, family: i32) -> Result<()> {
    let mut extended = vec![0u8; if family == AF_INET6 { 44 } else { 32 }];
    extended[4] = 5; // SO_EE_ORIGIN_ZEROCOPY
    extended[6] = u8::from(copied); // SO_EE_CODE_ZEROCOPY_COPIED
    extended[8..12].copy_from_slice(&lo.to_ne_bytes());
    extended[12..16].copy_from_slice(&hi.to_ne_bytes());
    m.msg_flags = MSG_ERRQUEUE;
    let mut used = 0;
    let (el, ek) = errqueue_level_kind(family);
    push_cmsg(&mut m, &mut used, el, ek, &extended)?;
    (m.msg_namelen, m.msg_controllen) = (0, used);
    store(p, &m)
}
fn copy_recvmsg_control(
    p: *mut msghdr,
    mut m: msghdr,
    inq: Option<i32>,
    stamp: Option<(i32, &[u8])>,
    tclass: Option<i32>,
    pktinfo: Option<&[u8]>,
) -> Result<()> {
    let mut used = 0;
    m.msg_flags = 0;
    if let Some(inq) = inq { push_cmsg(&mut m, &mut used, 6, 36, &inq.to_ne_bytes())?; }
    if let Some((kind, stamp)) = stamp { push_cmsg(&mut m, &mut used, SOL_SOCKET, kind, stamp)?; }
    if let Some(tc) = tclass { push_cmsg(&mut m, &mut used, IPPROTO_IPV6, IPV6_TCLASS, &tc.to_ne_bytes())?; }
    if let Some(pkt) = pktinfo { push_cmsg(&mut m, &mut used, IPPROTO_IPV6, IPV6_PKTINFO, pkt)?; }
    m.msg_controllen = used;
    copy_out((p as usize + std::mem::offset_of!(msghdr, msg_namelen)) as *mut u8, &m.msg_namelen.to_ne_bytes())?;
    copy_out((p as usize + std::mem::offset_of!(msghdr, msg_controllen)) as *mut u8, &m.msg_controllen.to_ne_bytes())?;
    copy_out((p as usize + std::mem::offset_of!(msghdr, msg_flags)) as *mut u8, &m.msg_flags.to_ne_bytes())
}
fn validate_iovecs(vectors: &[iovec], check_null: bool) -> Result<usize> {
    vectors.iter().try_fold(0usize, |total, v| {
        if check_null && v.iov_len != 0 && v.iov_base.is_null() { return Err(EFAULT); }
        total.checked_add(v.iov_len).filter(|&n| n <= isize::MAX as usize).ok_or(EINVAL)
    })
}
unsafe fn vectors_timestamp(
    fd: i32,
    v: *const iovec,
    count: i32,
    flags: i32,
    write: bool,
    beside: Vec<Beside>,
    (stamp, destination): (Option<u32>, Option<SocketAddr>),
) -> Result<i64> {
    if !(0..=1024).contains(&count) { return Err(EINVAL); }
    if count != 0 && v.is_null() { return Err(EFAULT); }
    let vectors = load_array(v, count as usize, 1024)?;
    let total = validate_iovecs(&vectors, !write)?;
    let id = owned(fd)?.ok_or(EBADF)?;
    let bufs: Vec<_> = vectors.iter().map(|v| (v.iov_base as usize, v.iov_len)).collect();
    if write {
        if flags & !(MSG_DONTWAIT | MSG_NOSIGNAL | MSG_ZEROCOPY | MSG_MORE | MSG_EOR | MSG_FASTOPEN) != 0 {
            return Err(runtime::unsupported_option("send flags"));
        }
        let op = if destination.is_some() || stamp.is_some() {
            Op::SendTo(bufs, flags, destination, stamp)
        } else {
            Op::Send(bufs, flags)
        };
        let result = retry(id, op, flags & MSG_DONTWAIT != 0, EPOLLOUT);
        maybe_sigpipe(&result, flags);
        return Ok(result?.value as i64);
    }
    if flags & !(MSG_DONTWAIT | MSG_PEEK) != 0 {
        return Err(runtime::unsupported_option("send/recv flags"));
    }
    read_to(fd, id, total.min(runtime::BYTES), flags, bufs, beside)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_readv(fd: i32, v: *const iovec, n: i32) -> ssize_t {
    ffi(|| if owned(fd)?.is_none() { raw(unsafe { syscall(SYS_readv, fd, v, n) }) }
        else { unsafe { vectors_timestamp(fd, v, n, 0, false, Vec::new(), (None, None)) } }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_writev(fd: i32, v: *const iovec, n: i32) -> ssize_t {
    ffi(|| if owned(fd)?.is_none() { raw(unsafe { syscall(SYS_writev, fd, v, n) }) }
        else { unsafe { vectors_timestamp(fd, v, n, 0, true, Vec::new(), (None, None)) } }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_sendmsg(fd: i32, p: *const msghdr, flags: i32) -> ssize_t {
    ffi(|| {
        if owned(fd)?.is_none() { return raw(unsafe { syscall(SYS_sendmsg, fd, p, flags) }); }
        if p.is_null() { return Err(EFAULT); }
        let m = load(p)?;
        let stamp = send_timestamp_control(&m)?;
        let destination = if !m.msg_name.is_null() {
            Some(unsafe { send_address(m.msg_name.cast(), m.msg_namelen, flags)? })
        } else { None };
        let n = i32::try_from(m.msg_iovlen).map_err(|_| EINVAL)?;
        unsafe { vectors_timestamp(fd, m.msg_iov, n, flags, true, Vec::new(), (stamp, destination)) }
    }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_recvmsg(fd: i32, p: *mut msghdr, flags: i32) -> ssize_t {
    ffi(|| {
        let Some(id) = owned(fd)? else { return raw(unsafe { syscall(SYS_recvmsg, fd, p, flags) }) };
        if p.is_null() { return Err(EFAULT); }
        let m = load(p)?;
        if flags & MSG_ERRQUEUE != 0 {
            if flags & !(MSG_ERRQUEUE | MSG_DONTWAIT) != 0 {
                return Err(runtime::unsupported_option("error queue recv flags"));
            }
            let _ = load_array(m.msg_iov, m.msg_iovlen, 1024)?;
            return error_queue(id, p);
        }
        if flags & !(MSG_DONTWAIT | MSG_PEEK) != 0 {
            return Err(runtime::unsupported_option("send/recv flags"));
        }
        let n = i32::try_from(m.msg_iovlen).map_err(|_| EINVAL)?;
        if !(0..=1024).contains(&n) { return Err(EINVAL); }
        let vectors = load_array(m.msg_iov, n as usize, 1024)?;
        let total = validate_iovecs(&vectors, true)?;
        let dests: Vec<_> = vectors.iter().map(|v| (v.iov_base as usize, v.iov_len)).collect();
        read_to(fd, id, total, flags, dests, vec![Beside::Message(p as usize, m)])
    }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_sendto(
    fd: i32, p: *const c_void, n: usize, flags: i32, addr: *const sockaddr, len: socklen_t,
) -> ssize_t {
    ffi(|| {
        if owned(fd)?.is_none() { return raw(unsafe { syscall(SYS_sendto, fd, p, n, flags, addr, len) }); }
        let destination = if !addr.is_null() { Some(unsafe { send_address(addr, len, flags)? }) }
            else if len != 0 { return Err(EFAULT); } else { None };
        let vector = iovec { iov_base: p.cast_mut(), iov_len: n };
        unsafe { vectors_timestamp(fd, &vector, 1, flags, true, Vec::new(), (None, destination)) }
    }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_recvfrom(
    fd: i32, p: *mut c_void, n: usize, flags: i32, addr: *mut sockaddr, len: *mut socklen_t,
) -> ssize_t {
    ffi(|| {
        let Some(id) = owned(fd)? else { return raw(unsafe { syscall(SYS_recvfrom, fd, p, n, flags, addr, len) }) };
        if !addr.is_null() && len.is_null() { return Err(EFAULT); }
        if flags & !(MSG_DONTWAIT | MSG_PEEK) != 0 { return Err(runtime::unsupported_option("send/recv flags")); }
        if n != 0 && p.is_null() { return Err(EFAULT); }
        if n > isize::MAX as usize { return Err(EINVAL); }
        if addr.is_null() {
            read_to(fd, id, n, flags, vec![(p as usize, n)], Vec::new())
        } else {
            read_to(fd, id, n, flags, vec![(p as usize, n)], vec![Beside::Peer(addr as usize, len as usize)])
        }
    }) as ssize_t
}

fn socket_option_feature(level: i32, name: i32) -> Result<()> {
    if !cfg!(feature = "linux")
        && matches!(
            (level, name),
            (IPPROTO_TCP, TCP_CORK | TCP_INFO | TCP_CC_INFO | TCP_USER_TIMEOUT | TCP_NOTSENT_LOWAT
                | TCP_INQ | TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT | TCP_FASTOPEN
                | TCP_FASTOPEN_CONNECT | TCP_FASTOPEN_KEY | TCP_SYNCNT)
                | (SOL_SOCKET, SO_ZEROCOPY | SO_MARK | SO_DOMAIN | SO_PROTOCOL | 37 | 65)
                | (IPPROTO_IP, IP_FREEBIND | IP_MTU_DISCOVER | IP_MTU)
                | (IPPROTO_IPV6, IPV6_FREEBIND)
        )
    {
        return Err(ENOPROTOOPT);
    }
    Ok(())
}
fn timeout_option(level: i32, name: i32) -> Option<bool> {
    (level == SOL_SOCKET).then_some(match name {
        SO_RCVTIMEO | 66 => false,
        SO_SNDTIMEO | 67 => true,
        _ => return None,
    })
}
fn timeout_micros([seconds, micros]: [i64; 2]) -> Result<u64> {
    if !(0..1_000_000).contains(&micros) { return Err(EDOM); }
    if seconds < 0 { return Ok(0); }
    (seconds as u64).checked_mul(1_000_000).and_then(|n| n.checked_add(micros as u64)).ok_or(EINVAL)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_setsockopt(
    fd: i32, level: i32, name: i32, p: *const c_void, len: socklen_t,
) -> i32 {
    ffi(|| {
        let Some(id) = owned(fd)? else { return raw(unsafe { syscall(SYS_setsockopt, fd, level, name, p, len) }) };
        socket_option_feature(level, name)?;
        if (len as i32) < 0 { return Err(EINVAL); }
        if (level, name) == (IPPROTO_TCP, TCP_FASTOPEN_KEY) {
            #[cfg(feature = "tfo-linux-cookie")]
            {
                if len != 16 { return Err(EINVAL); }
                call(id, Op::SetFastOpenKey(LinuxSipHash24Key::new(load(p.cast::<[u8; 16]>())?)))?;
                return Ok(0);
            }
            #[cfg(not(feature = "tfo-linux-cookie"))]
            return Err(ENOPROTOOPT);
        }
        if matches!(
            (level, name),
            (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF | 37 | 65) | (IPPROTO_TCP, TCP_FASTOPEN | TCP_FASTOPEN_CONNECT)
        ) && (len as i32) < 4 {
            return Err(EINVAL);
        }
        if (level, name) == (SOL_SOCKET, SO_LINGER) {
            if len < 8 { return Err(EINVAL); }
            let [onoff, linger] = load(p.cast::<[i32; 2]>())?;
            call(id, Op::SetLinger(onoff, linger))?;
            return Ok(0);
        }
        if level == IPPROTO_IPV6 {
            if len < 4 { return Err(EINVAL); }
            let value = if p.is_null() { 0 } else { load(p.cast::<i32>())? };
            call(id, Op::Set(level, name, value))?;
            return Ok(0);
        }
        if level == IPPROTO_IP && matches!(name, IP_TTL | IP_FREEBIND) && len == 0 {
            return Err(EINVAL);
        }
        if p.is_null() { return Err(EFAULT); }
        if let Some(send) = timeout_option(level, name) {
            if len < 16 { return Err(EINVAL); }
            call(id, Op::SetTimeout(send, timeout_micros(load(p.cast::<[i64; 2]>())?)?))?;
            return Ok(0);
        }
        if level == SOL_SOCKET && matches!(name, 37 | 65) && len == 8 {
            let _ = load(p.cast::<[i32; 2]>())?;
        }
        let value = match (level, name) {
            (IPPROTO_IP, IP_FREEBIND | IP_TTL) if len < 4 => load(p.cast::<u8>())? as i32,
            (IPPROTO_IP, IP_TOS | IP_MTU_DISCOVER) if len == 1 => load(p.cast::<u8>())? as i32,
            (IPPROTO_IP, IP_TOS | IP_MTU_DISCOVER) if len != 4 => return Err(EINVAL),
            _ if len < 4 => return Err(EINVAL),
            _ => load(p.cast::<i32>())?,
        };
        if (level, name) == (SOL_SOCKET, SO_MARK) {
            let (mut header, mut data) = ([0x20080522u32, 0], [0u32; 6]);
            raw(unsafe { syscall(SYS_capget, header.as_mut_ptr(), data.as_mut_ptr()) })?;
            if data[0] & ((1 << 12) | (1 << 13)) == 0 { return Err(EPERM); }
        }
        call(id, Op::Set(level, name, value))?;
        Ok(0)
    }) as i32
}
fn write_opt(p: *mut c_void, len: *mut socklen_t, bytes: &[u8], requested: usize) -> Result<i64> {
    let n = requested.min(bytes.len());
    copy_out(p.cast(), &bytes[..n])?;
    store(len, &(n as u32))?;
    Ok(0)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_getsockopt(
    fd: i32, level: i32, name: i32, p: *mut c_void, len: *mut socklen_t,
) -> i32 {
    ffi(|| {
        let Some(id) = owned(fd)? else { return raw(unsafe { syscall(SYS_getsockopt, fd, level, name, p, len) }) };
        socket_option_feature(level, name)?;
        if (level, name) == (IPPROTO_TCP, TCP_FASTOPEN_KEY) { return Err(ENOPROTOOPT); }
        if matches!(
            (level, name),
            (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF | 37 | 65 | SO_LINGER) | (IPPROTO_TCP, TCP_FASTOPEN | TCP_FASTOPEN_CONNECT)
        ) {
            let requested = load(len)?;
            if (requested as i32) < 0 { return Err(EINVAL); }
            return if level == SOL_SOCKET && matches!(name, 37 | 65 | SO_LINGER) {
                let op = if name == SO_LINGER { Op::GetLinger } else { Op::Get(level, name) };
                write_opt(p, len, &call(id, op)?.bytes, requested as usize)
            } else {
                write_opt(p, len, &call(id, Op::Get(level, name))?.value.to_ne_bytes(), requested as usize)
            };
        }
        if p.is_null() || len.is_null() { return Err(EFAULT); }
        let requested = load(len)?;
        if (requested as i32) < 0 { return Err(EINVAL); }
        if (level, name) == (SOL_SOCKET, SO_ERROR) {
            call(id, Op::GetErrorTo(p as usize, len as usize, requested))?;
            return Ok(0);
        }
        if let Some(send) = timeout_option(level, name) {
            let micros = call(id, Op::GetTimeout(send))?.timeout_us;
            let mut value = [0u8; 16];
            value[..8].copy_from_slice(&((micros / 1_000_000) as i64).to_ne_bytes());
            value[8..].copy_from_slice(&((micros % 1_000_000) as i64).to_ne_bytes());
            return write_opt(p, len, &value, requested as usize);
        }
        if let Some(option) = match (level, name) { (IPPROTO_TCP, TCP_INFO) => Some(1), (IPPROTO_TCP, TCP_CC_INFO) => Some(2), _ => None } {
            let req = requested as usize;
            let op = if option == 1 { Op::TransportPrefix(option, req) } else { Op::Transport(option) };
            return write_opt(p, len, &call(id, op)?.bytes, req);
        }
        let raw = call(id, Op::Get(level, name))?.value;
        let req = requested as usize;
        if level == IPPROTO_IP
            && matches!(name, IP_TOS | IP_TTL | IP_MTU_DISCOVER | IP_FREEBIND)
            && (1..4).contains(&req)
            && (0..=255).contains(&raw)
        {
            return write_opt(p, len, &[raw as u8], 1);
        }
        write_opt(p, len, &raw.to_ne_bytes(), req)
    }) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_fcntl_dispatch(fd: i32, cmd: i32, arg: c_ulong) -> i32 {
    ffi(|| {
        if [F_DUPFD, F_DUPFD_CLOEXEC].contains(&cmd) { return duplicate(fd, None, cmd, arg); }
        let Some(id) = owned(fd)? else {
            if cmd == F_GETOWN {
                #[repr(C)]
                struct Owner { kind: i32, pid: i32 }
                let mut owner = Owner { kind: 0, pid: 0 };
                raw(unsafe { syscall(SYS_fcntl, fd, 16, &mut owner) })?; // F_GETOWN_EX
                return Ok(if owner.kind == 2 { -owner.pid } else { owner.pid } as i64); // F_OWNER_PGRP
            }
            return raw(unsafe { syscall(SYS_fcntl, fd, cmd, arg) });
        };
        match cmd {
            F_GETFL | F_SETFL => Ok(call(id, Op::Flags(cmd, arg as i32))?.value as i64),
            F_GETFD | F_SETFD => raw(unsafe { syscall(SYS_fcntl, fd, cmd, arg) }),
            _ => Err(EOPNOTSUPP),
        }
    }) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_ioctl_dispatch(fd: i32, cmd: c_ulong, arg: c_ulong) -> i32 {
    ffi(|| {
        let Some(id) = owned(fd)? else { return raw(unsafe { syscall(SYS_ioctl, fd, cmd, arg) }) };
        match cmd {
            FIONBIO => {
                if arg == 0 { return Err(EFAULT); }
                let n = load(arg as *const i32)?;
                call(id, Op::Flags(F_SETFL, if n != 0 { O_NONBLOCK } else { 0 }))?;
                Ok(0)
            }
            FIONREAD => {
                if arg == 0 { return Err(EFAULT); }
                store(arg as *mut i32, &call(id, Op::Available)?.value)?;
                Ok(0)
            }
            FIOCLEX | FIONCLEX => raw(unsafe { syscall(SYS_ioctl, fd, cmd) }),
            _ => Err(EOPNOTSUPP),
        }
    }) as i32
}
boundary_entry!(fcntl, "ntcp_variadic_fcntl", () -> i32);
boundary_entry!(fcntl64, "ntcp_variadic_fcntl", () -> i32);
boundary_entry!(ioctl, "ntcp_variadic_ioctl", () -> i32);

fn remove_alias(tokens: &mut Tokens, fd: i32) -> Option<u64> {
    let t = tokens.remove(&fd)?;
    (!tokens.holds(t.id)).then_some(t.id)
}
fn finish_close(last: Option<u64>) -> Result<()> {
    if let Some(id) = last {
        readiness::closed(id);
        call(id, Op::Close)?;
    }
    Ok(())
}
fn duplicate(fd: i32, new: Option<i32>, cmd: i32, arg: c_ulong) -> Result<i64> {
    duplicate_registered(fd, new, cmd, arg).map(|(fd, _)| fd)
}
fn duplicate_registered(fd: i32, new: Option<i32>, cmd: i32, arg: c_ulong) -> Result<(i64, bool)> {
    let kernel = || unsafe {
        match new {
            Some(n) if cmd == SYS_dup3 as i32 => syscall(SYS_dup3, fd, n, arg),
            Some(n) => syscall(SYS_dup2, fd, n),
            None if cmd == SYS_dup as i32 => syscall(SYS_dup, fd),
            None => syscall(SYS_fcntl, fd, cmd, arg),
        }
    };
    if INTERNAL.with(Cell::get) {
        return raw(kernel()).map(|fd| (fd, false));
    }
    let epoll = readiness::known_epoll(fd);
    let onto_epoll = new.is_some_and(readiness::known_epoll);
    if let Some(_native) = NativeMutation::enter()
        && !inherited(&SOCKET_FDS, fd)
        && !epoll
        && new.is_none_or(|n| !inherited(&SOCKET_FDS, n) && !onto_epoll)
    {
        return raw(kernel()).map(|fd| (fd, false));
    }
    mutation_context()?;
    #[cfg(test)]
    run_hook(&DUP_BEFORE_LOCK);
    let (result, last, registered) = {
        let mut tokens = TOKENS.lock().map_err(|_| EIO)?;
        let _mutation = Mutation::enter();
        #[cfg(test)]
        run_hook(&DUP_AFTER_MUTATION);
        if new == Some(fd) {
            let registered = tokens.get(&fd).is_some_and(|t| t.matches(fd));
            return raw(kernel()).map(|fd| (fd, registered));
        }
        if cmd == SYS_dup3 as i32 && arg & !(O_CLOEXEC as c_ulong) != 0 { return Err(EINVAL); }
        let alias = tokens.get(&fd).filter(|t| t.matches(fd)).map(|t| Token {
            slot: None, id: t.id, retained: t.retained.clone(), dev: t.dev, ino: t.ino, input: t.input.clone(),
        });
        let source = alias.as_ref().map(|t| t.id);
        if alias.is_some() {
            let mut limit: rlimit = unsafe { std::mem::zeroed() };
            raw(unsafe { syscall(SYS_getrlimit, RLIMIT_NOFILE, &mut limit) })?;
            if new.is_some_and(|n| n < 0 || n as rlim_t >= limit.rlim_cur) { return Err(EBADF); }
            if new.is_none() && [F_DUPFD, F_DUPFD_CLOEXEC].contains(&cmd)
                && ((arg as i32) < 0 || (arg as i32) as rlim_t >= limit.rlim_cur)
            {
                return Err(EINVAL);
            }
        }
        let reused_slot = new.and_then(|n| tokens.get(&n)).and_then(|t| t.slot);
        let slot = match (&alias, reused_slot, new) {
            (Some(_), Some(s), _) => Some(s),
            (Some(_), None, Some(n)) => Some(reserve_fd(&SOCKET_FDS, n)?),
            _ => None,
        };
        let result = match raw(kernel()) {
            Ok(n) => n,
            Err(e) => {
                if reused_slot.is_none() && let Some(s) = slot { SOCKET_FDS.release(s); }
                return Err(e);
            }
        };
        let slot = match slot {
            None if alias.is_some() => match reserve_fd(&SOCKET_FDS, result as i32) {
                Ok(s) => Some(s),
                Err(e) => { unsafe { syscall(SYS_close, result); } return Err(e); }
            },
            s => s,
        };
        #[cfg(test)]
        run_hook(&DUP_AFTER_KERNEL);
        if alias.is_some() && let Some(t) = new.and_then(|n| tokens.get_mut(&n)) { t.slot = None; }
        let last = new.and_then(|n| remove_alias(&mut tokens, n));
        if let Some(mut t) = alias {
            t.slot = slot;
            tokens.insert(result as i32, t);
        }
        if let Some(n) = new { readiness::close_epoll(n)?; }
        if epoll && let Err(e) = readiness::dup_epoll(fd, result as i32) {
            unsafe { syscall(SYS_close, result); }
            return Err(e);
        }
        (result, last.filter(|id| Some(*id) != source), source.is_some())
    };
    let _ = finish_close(last);
    Ok((result, registered))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_dup(fd: i32) -> i32 { ffi(|| duplicate(fd, None, SYS_dup as i32, 0)) as i32 }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_dup2(fd: i32, new: i32) -> i32 { ffi(|| duplicate(fd, Some(new), SYS_dup2 as i32, 0)) as i32 }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_dup3(fd: i32, new: i32, flags: i32) -> i32 {
    ffi(|| duplicate(fd, Some(new), SYS_dup3 as i32, flags as c_ulong)) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{run_child, sockaddr_v4};

    fn new_in_memory(flags: i32) -> (i32, u64) {
        let id = call(0, Op::New(flags)).unwrap().value as u64;
        let (fd, t) = token(SOCK_CLOEXEC).unwrap();
        install(fd, t, id).unwrap();
        (fd, id)
    }
    fn raise_nofile(wanted: rlim_t) -> bool {
        let mut limit: rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { getrlimit(RLIMIT_NOFILE, &mut limit) }, 0);
        if limit.rlim_cur < wanted && limit.rlim_max > limit.rlim_cur {
            limit.rlim_cur = wanted.min(limit.rlim_max);
            assert_eq!(unsafe { setrlimit(RLIMIT_NOFILE, &limit) }, 0);
        }
        limit.rlim_cur >= wanted
    }

    #[test]
    fn so_linger_abi_round_trip_lengths_and_faults() {
        if !run_child("tests::so_linger_abi_round_trip_lengths_and_faults", "NTCP_TEST_LINGER_ABI_CHILD") { return; }
        assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
        let (fd, _) = new_in_memory(SOCK_NONBLOCK);
        let get = |req: socklen_t| {
            let (mut b, mut len) = ([0xa5u8; 16], req);
            let r = unsafe { ntcp_managed_getsockopt(fd, SOL_SOCKET, SO_LINGER, b.as_mut_ptr().cast(), &mut len) };
            (r, len, b)
        };
        let set = |v: [i32; 2], len: socklen_t| unsafe { ntcp_managed_setsockopt(fd, SOL_SOCKET, SO_LINGER, v.as_ptr().cast(), len) };
        let linger = |b: [u8; 16]| [i32::from_ne_bytes(b[..4].try_into().unwrap()), i32::from_ne_bytes(b[4..8].try_into().unwrap())];
        let (r, l, b) = get(8); assert_eq!((r, l, linger(b)), (0, 8, [0, 0]));
        assert_eq!(set([1, 5], 8), 0);
        let (r, l, b) = get(16); assert_eq!((r, l, linger(b), &b[8..]), (0, 8, [1, 5], &[0xa5; 8][..]));
        let (r, l, b) = get(4); assert_eq!((r, l, &b[..4], &b[4..]), (0, 4, &1i32.to_ne_bytes()[..], &[0xa5; 12][..]));
        assert_eq!((get(u32::MAX).0, get(u32::MAX).1, errno()), (-1, u32::MAX, EINVAL));
        assert_eq!((set([0, 9], 7), errno()), (-1, EINVAL));
        assert_eq!((unsafe { ntcp_managed_setsockopt(fd, SOL_SOCKET, SO_LINGER, ptr::null(), 8) }, errno()), (-1, EFAULT));
        for (v, len, want) in [([0, 9], 12, [0, 5]), ([1, -1], 8, [1, (i64::MAX / 1000) as i32]), ([1, 0], 8, [1, 0])] {
            assert_eq!((set(v, len), linger(get(8).2)), (0, want));
        }
        assert_eq!(unsafe { close(fd) }, 0);
    }

    #[cfg(feature = "linux")]
    #[test]
    fn tcp_info_prefix_abi_lengths_and_faults() {
        if !run_child("tests::tcp_info_prefix_abi_lengths_and_faults", "NTCP_TEST_INFO_ABI_CHILD") { return; }
        assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
        let (fd, id) = new_in_memory(SOCK_NONBLOCK);
        assert_eq!(call(id, Op::Connect("10.73.0.3:2000".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let full = call(id, Op::Transport(1)).unwrap().bytes;
        assert_eq!((full.len(), full[0]), (280, 2));
        let assert_prefix = |bytes: &[u8]| {
            for (o, &b) in bytes.iter().enumerate() { if !(52..56).contains(&o) { assert_eq!(b, full[o], "offset {o}"); } }
        };
        unsafe {
            for req in [0, 1, 6, 7, 9, 191, 192, 193, 195, 196, 280, 512] {
                let (mut b, mut len) = ([0xa5; 512], req);
                assert_eq!((ntcp_managed_getsockopt(fd, IPPROTO_TCP, TCP_INFO, b.as_mut_ptr().cast(), &mut len), len), (0, req.min(280)));
                assert_prefix(&b[..len as usize]);
                assert!(b[len as usize..].iter().all(|&x| x == 0xa5));
            }
            for req in [1 << 31, u32::MAX] {
                let (mut b, mut len) = ([0xa5; 280], req);
                assert_eq!((ntcp_managed_getsockopt(fd, IPPROTO_TCP, TCP_INFO, b.as_mut_ptr().cast(), &mut len), errno(), len, b), (-1, EINVAL, req, [0xa5; 280]));
            }
            for req in [0, 1, 192, 280] {
                let mut len = req;
                assert_eq!((ntcp_managed_getsockopt(fd, IPPROTO_TCP, TCP_INFO, ptr::null_mut(), &mut len), errno(), len), (-1, EFAULT, req));
                let r = ntcp_managed_getsockopt(fd, IPPROTO_TCP, TCP_INFO, ptr::dangling_mut::<c_void>(), &mut len);
                assert_eq!((r, len), (if req == 0 { 0 } else { -1 }, req));
                if req != 0 { assert_eq!(errno(), EFAULT); }
            }
            let mut b = [0xa5; 280];
            for len in [ptr::null_mut(), ptr::dangling_mut::<socklen_t>()] {
                assert_eq!((ntcp_managed_getsockopt(fd, IPPROTO_TCP, TCP_INFO, b.as_mut_ptr().cast(), len), errno(), b), (-1, EFAULT, [0xa5; 280]));
            }
            let page = mmap(ptr::null_mut(), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            assert_ne!(page, MAP_FAILED);
            let len = page.cast::<socklen_t>();
            *len = 193;
            assert_eq!(mprotect(page, 4096, PROT_READ), 0);
            assert_eq!((ntcp_managed_getsockopt(fd, IPPROTO_TCP, TCP_INFO, b.as_mut_ptr().cast(), len), errno(), *len), (-1, EFAULT, 193));
            assert_prefix(&b[..193]);
            assert_eq!((&b[193..], munmap(page, 4096)), (&[0xa5; 87][..], 0));
            let mut len = 280;
            assert_eq!((ntcp_managed_getsockopt(fd, IPPROTO_TCP, TCP_CC_INFO, b.as_mut_ptr().cast(), &mut len), len, close(fd)), (0, 0, 0));
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
    //= type=test
    //# If no OPEN precedes this command or the
    //# calling process is not authorized to use this connection, an error is
    //# returned.
    #[test]
    fn socket_buffer_abi_native_differential_and_shared_aliases() {
        if !run_child("tests::socket_buffer_abi_native_differential_and_shared_aliases", "NTCP_TEST_BUFFER_ABI_CHILD") { return; }
        assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
        let (fd, _) = new_in_memory(SOCK_NONBLOCK);
        unsafe {
            let mut bytes = vec![0u8; 65536];
            let mut v = iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
            let mut m: msghdr = std::mem::zeroed();
            (m.msg_iov, m.msg_iovlen) = (&mut v, 1);
            for (flags, exp) in [(MSG_WAITALL, EOPNOTSUPP), (MSG_DONTWAIT, ENOTCONN)] {
                assert_eq!((recv(fd, bytes.as_mut_ptr().cast(), bytes.len(), flags), errno()), (-1, exp));
                assert_eq!((recvfrom(fd, bytes.as_mut_ptr().cast(), bytes.len(), flags, ptr::null_mut(), ptr::null_mut()), errno()), (-1, exp));
                assert_eq!((recvmsg(fd, &mut m, flags), errno()), (-1, exp));
            }
        }
        let (alias, native) = (unsafe { dup(fd) }, unsafe { syscall(SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) as i32 });
        assert!(alias >= 0 && native >= 0);
        for (name, minimum) in [(SO_SNDBUF, 4608), (SO_RCVBUF, 2304)] {
            for request in [0i32, 1, 1024, 65536, -1, i32::MAX] {
                assert_eq!(unsafe { ntcp_managed_setsockopt(fd, SOL_SOCKET, name, (&request as *const i32).cast(), 4) }, 0);
                let (mut value, mut len) = (0i32, 8u32);
                assert_eq!(unsafe { ntcp_managed_getsockopt(alias, SOL_SOCKET, name, (&mut value as *mut i32).cast(), &mut len) }, 0);
                assert_eq!((len, value), (4, ((request as u32).min(4 << 20) * 2).max(minimum) as i32));
                if (0..=65536).contains(&request) {
                    let (mut nv, mut nl) = (0i32, 4u32);
                    assert_eq!(unsafe { syscall(SYS_setsockopt, native, SOL_SOCKET, name, &request, 4) }, 0);
                    assert_eq!(unsafe { syscall(SYS_getsockopt, native, SOL_SOCKET, name, &mut nv, &mut nl) }, 0);
                    if nv == (request * 2).max(minimum as i32) { assert_eq!(value, nv); }
                }
                for req in 0..=3u32 {
                    let (mut short, mut len) = ([0xa5; 4], req);
                    assert_eq!(unsafe { ntcp_managed_getsockopt(alias, SOL_SOCKET, name, short.as_mut_ptr().cast(), &mut len) }, 0);
                    assert_eq!((len, &short[..req as usize]), (req, &value.to_ne_bytes()[..req as usize]));
                    assert!(short[req as usize..].iter().all(|&b| b == 0xa5));
                }
            }
            for len in [0u32, 1, 3, u32::MAX, 1 << 31] {
                assert_eq!((unsafe { ntcp_managed_setsockopt(fd, SOL_SOCKET, name, ptr::null(), len) }, errno()), (-1, EINVAL));
            }
            assert_eq!((unsafe { ntcp_managed_setsockopt(fd, SOL_SOCKET, name, ptr::null(), 4) }, errno()), (-1, EFAULT));
            for (len_in, exp) in [(0u32, Ok(())), (u32::MAX, Err(EINVAL)), (4, Err(EFAULT))] {
                let mut len = len_in;
                let r = unsafe { ntcp_managed_getsockopt(fd, SOL_SOCKET, name, ptr::null_mut(), &mut len) };
                match exp { Ok(()) => assert_eq!(r, 0), Err(e) => assert_eq!((r, errno()), (-1, e)) }
            }
        }
        unsafe { assert_eq!((close(alias), close(fd), syscall(SYS_close, native)), (0, 0, 0)); }
    }

    static SIGNAL_PIPE: AtomicI32 = AtomicI32::new(-1);
    static SIGNAL_SOCKET: AtomicI32 = AtomicI32::new(-1);
    static SIGNAL_EPOLL: AtomicI32 = AtomicI32::new(-1);
    static SIGNAL_RESULT: AtomicI32 = AtomicI32::new(0);

    extern "C" fn signal_io(_: i32) {
        let (pipe, sock, byte, mut out) = (SIGNAL_PIPE.load(Ordering::Relaxed), SIGNAL_SOCKET.load(Ordering::Relaxed), 1u8, 0u8);
        let alias = unsafe { dup(pipe) };
        let mut p = pollfd { fd: pipe, events: POLLOUT, revents: 0 };
        let zero = timespec { tv_sec: 0, tv_nsec: 0 };
        let mut set: fd_set = unsafe { std::mem::zeroed() };
        unsafe { FD_SET(p.fd, &mut set) };
        let mut tv = timeval { tv_sec: 0, tv_usec: 0 };
        let n = p.fd.max(sock) + 1;
        let ok = unsafe { write(pipe, (&byte as *const u8).cast(), 1) } == 1
            && alias >= 0 && unsafe { close(alias) } == 0
            && unsafe { read(sock, (&mut out as *mut u8).cast(), 1) } == -1 && errno() == EDEADLK
            && unsafe { readiness::poll(&mut p, 1, 0) } == 1
            && unsafe { readiness::ppoll(&mut p, 1, &zero, ptr::null()) } == 1
            && unsafe { readiness::select(n, ptr::null_mut(), &mut set, ptr::null_mut(), &mut tv) } == 1
            && unsafe { readiness::pselect(n, ptr::null_mut(), &mut set, ptr::null_mut(), &zero, ptr::null()) } == 1
            && { p.fd = sock; (unsafe { readiness::poll(&mut p, 1, 0) }) == -1 && errno() == EDEADLK };
        SIGNAL_RESULT.store(if ok { 1 } else { -1 }, Ordering::Relaxed);
    }

    unsafe extern "C" fn signal_close(_: i32) {
        let (sock, pipe, epfd, mut byte) = (
            SIGNAL_SOCKET.load(Ordering::Relaxed), SIGNAL_PIPE.load(Ordering::Relaxed),
            SIGNAL_EPOLL.load(Ordering::Relaxed), 0u8,
        );
        let mut ev = epoll_event { events: 0, u64: 0 };
        let alias = unsafe { dup(pipe) };
        let ok = unsafe { close(sock) } == -1 && errno() == EDEADLK
            && unsafe { read(sock, (&mut byte as *mut u8).cast(), 1) } == -1 && errno() == EDEADLK
            && unsafe { readiness::epoll_wait(epfd, &mut ev, 1, 0) } == -1 && errno() == EDEADLK
            && alias >= 0 && unsafe { close(alias) } == 0;
        SIGNAL_RESULT.store(if ok { 2 } else { -2 }, Ordering::Relaxed);
    }

    #[test]
    fn signal_native_pipe_bypasses_locked_tokens_and_virtual_recursion_fails_closed() {
        let mut pipes = [-1; 2];
        assert_eq!(unsafe { syscall(SYS_pipe2, pipes.as_mut_ptr(), O_CLOEXEC) }, 0);
        let (fd, t) = token(SOCK_CLOEXEC).unwrap();
        install(fd, t, 993).unwrap();
        PID.store(unsafe { syscall(SYS_getpid) as i32 }, Ordering::Release);
        SIGNAL_PIPE.store(pipes[1], Ordering::Relaxed);
        SIGNAL_SOCKET.store(fd, Ordering::Relaxed);
        let (mut action, mut old): (sigaction, sigaction) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        action.sa_sigaction = signal_io as *const () as usize;
        SIGNAL_RESULT.store(0, Ordering::Relaxed);
        assert_eq!(unsafe { libc::sigaction(SIGUSR1, &action, &mut old) }, 0);
        struct Restore(sigaction);
        impl Drop for Restore {
            fn drop(&mut self) {
                NATIVE_CLOSE_ENTERED.with(|h| h.borrow_mut().take());
                unsafe { libc::alarm(0); libc::sigaction(SIGUSR1, &self.0, ptr::null_mut()); }
            }
        }
        let restore = Restore(old);
        unsafe { libc::alarm(5) };
        assert_eq!(ffi(|| {
            let _tokens = TOKENS.lock().unwrap();
            raw(unsafe { syscall(SYS_tgkill, syscall(SYS_getpid), syscall(SYS_gettid), SIGUSR1) })
        }), 0);
        assert_eq!(SIGNAL_RESULT.load(Ordering::Relaxed), 1);
        SIGNAL_RESULT.store(0, Ordering::Relaxed);
        let epfd = unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 };
        let mut event = epoll_event { events: EPOLLIN as u32, u64: 0 };
        assert!(epfd >= 0 && unsafe { readiness::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut event) } == 0);
        SIGNAL_EPOLL.store(epfd, Ordering::Relaxed);
        action.sa_sigaction = signal_close as *const () as usize;
        assert_eq!(unsafe { libc::sigaction(SIGUSR1, &action, ptr::null_mut()) }, 0);
        let native = unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 };
        assert!(native >= 0);
        let entered = std::rc::Rc::new(Cell::new(false));
        let hook_entered = entered.clone();
        NATIVE_CLOSE_ENTERED.with(|h| *h.borrow_mut() = Some(Box::new(move || {
            hook_entered.set(true);
            assert_eq!(unsafe { syscall(SYS_tgkill, syscall(SYS_getpid), syscall(SYS_gettid), SIGUSR1) }, 0);
        })));
        {
            let _tokens = TOKENS.lock().unwrap();
            assert!(FD_MUTATION.load(Ordering::Acquire) >= 0);
            assert_eq!(unsafe { close(native) }, 0);
        }
        drop(restore);
        assert!(entered.get() && SIGNAL_RESULT.load(Ordering::Relaxed) == 2);
        let mut byte = 0u8;
        assert_eq!(unsafe { read(pipes[0], (&mut byte as *mut u8).cast(), 1) }, 1);
        readiness::close_epoll(epfd).unwrap();
        TOKENS.lock().unwrap().remove(&fd);
        unsafe { close(epfd); syscall(SYS_close, fd); close(pipes[0]); close(pipes[1]); }
    }

    #[test]
    fn duplicate_reclassifies_native_source_after_replacement() {
        let ((source, t1), (target, t2)) = (token(SOCK_CLOEXEC).unwrap(), token(SOCK_CLOEXEC).unwrap());
        install(source, t1, 980).unwrap();
        install(target, t2, 981).unwrap();
        let native = unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 };
        assert!(native >= 0);
        let (entered, resume) = (Arc::new(std::sync::Barrier::new(2)), Arc::new(std::sync::Barrier::new(2)));
        let (e2, r2) = (entered.clone(), resume.clone());
        let worker = std::thread::spawn(move || {
            DUP_BEFORE_LOCK.with(|h| *h.borrow_mut() = Some(Box::new(move || { e2.wait(); r2.wait(); })));
            duplicate_registered(native, Some(target), SYS_dup2 as i32, 0)
        });
        entered.wait();
        assert_eq!(duplicate(source, Some(native), SYS_dup2 as i32, 0), Ok(native as i64));
        resume.wait();
        assert_eq!((worker.join().unwrap(), owned(target), owned(native)), (Ok((target as i64, true)), Ok(Some(980)), Ok(Some(980))));
        let mut tokens = TOKENS.lock().unwrap();
        for fd in [source, native, target] { tokens.remove(&fd); unsafe { syscall(SYS_close, fd); } }
    }

    #[test]
    fn managed_descriptors_are_not_capped_at_512() {
        assert!(raise_nofile(2048));
        let (source, t) = token(SOCK_CLOEXEC).unwrap();
        install(source, t, 996).unwrap();
        let mut aliases: Vec<i32> = (0..600).map(|_| duplicate(source, None, SYS_dup as i32, 0).unwrap() as i32).collect();
        aliases.push(duplicate(source, None, F_DUPFD_CLOEXEC, 1500).unwrap() as i32);
        assert!(*aliases.last().unwrap() >= 1500);
        let target = (1600..2048).find(|&fd| unsafe { syscall(SYS_fcntl, fd, F_GETFD) } < 0).unwrap();
        assert!(!inherited(&SOCKET_FDS, target) && duplicate(source, Some(target), SYS_dup2 as i32, 0) == Ok(target as i64));
        aliases.push(target);
        for &fd in &aliases { assert!(inherited(&SOCKET_FDS, fd) && owned(fd) == Ok(Some(996))); }
        let mut tokens = TOKENS.lock().unwrap();
        for fd in aliases.into_iter().chain([source]) {
            tokens.remove(&fd);
            assert!(!inherited(&SOCKET_FDS, fd));
            unsafe { syscall(SYS_close, fd); }
        }
    }

    #[test]
    fn close_waits_for_managed_over_native_publication() {
        for before_pub in [true, false] {
            let (source, t) = token(SOCK_CLOEXEC).unwrap();
            install(source, t, 982).unwrap();
            let target = unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 };
            assert!(target >= 0);
            let (replaced, resume) = (Arc::new(std::sync::Barrier::new(2)), Arc::new(std::sync::Barrier::new(2)));
            let (rp2, rs2) = (replaced.clone(), resume.clone());
            let worker = std::thread::spawn(move || {
                let pause: Box<dyn FnOnce()> = Box::new(move || { rp2.wait(); rs2.wait(); });
                (if before_pub { &DUP_AFTER_MUTATION } else { &DUP_AFTER_KERNEL }).with(|h| *h.borrow_mut() = Some(pause));
                duplicate(source, Some(target), SYS_dup2 as i32, 0)
            });
            replaced.wait();
            assert!(inherited(&SOCKET_FDS, target) == !before_pub && NativeMutation::enter().is_none());
            let (tx, rx) = std::sync::mpsc::channel();
            let closer = std::thread::spawn(move || {
                CLOSE_BEFORE_LOCK.with(|h| *h.borrow_mut() = Some(Box::new(move || tx.send(()).unwrap())));
                unsafe { close(target) }
            });
            rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            resume.wait();
            assert_eq!((worker.join().unwrap(), closer.join().unwrap(), owned(source)), (Ok(target as i64), 0, Ok(Some(982))));
            assert!(!TOKENS.lock().unwrap().of(982).any(|(fd, _)| fd != source));
            TOKENS.lock().unwrap().remove(&source);
            unsafe { syscall(SYS_close, source); }
        }
    }

    #[test]
    fn fork_child_native_mutations_bypass_vanished_writer() {
        if !run_child("tests::fork_child_native_mutations_bypass_vanished_writer", "NTCP_TEST_FORK_MUTATION_CHILD") { return; }
        PID.store(unsafe { syscall(SYS_getpid) as i32 }, Ordering::Release);
        let (source, t) = token(SOCK_CLOEXEC).unwrap();
        install(source, t, 984).unwrap();
        let (target, epfd) = (unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 }, unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 });
        let mut event = epoll_event { events: EPOLLIN as u32, u64: 0 };
        let mut pipe = [-1; 2];
        assert!(target >= 0 && epfd >= 0);
        assert_eq!((unsafe { readiness::epoll_ctl(epfd, EPOLL_CTL_ADD, source, &mut event) }, unsafe { syscall(SYS_pipe2, pipe.as_mut_ptr(), O_CLOEXEC) }), (0, 0));
        let (entered, resume) = (Arc::new(std::sync::Barrier::new(2)), Arc::new(std::sync::Barrier::new(2)));
        let (e2, r2) = (entered.clone(), resume.clone());
        let worker = std::thread::spawn(move || {
            DUP_AFTER_MUTATION.with(|h| *h.borrow_mut() = Some(Box::new(move || { e2.wait(); r2.wait(); })));
            duplicate(source, Some(target), SYS_dup2 as i32, 0)
        });
        entered.wait();
        assert_eq!(FD_MUTATION.load(Ordering::Acquire), -1);
        let pid = unsafe { syscall(SYS_fork) as i32 };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::alarm(5) };
            let (alias, fa) = (unsafe { dup(target) }, ntcp_fcntl_dispatch(target, F_DUPFD_CLOEXEC, 0));
            let ok = alias >= 0 && unsafe { dup2(target, alias) } == alias && unsafe { dup3(target, alias, O_CLOEXEC) } == alias
                && fa >= 0 && unsafe { close(fa) } == 0
                && unsafe { file_transfer::ntcp_managed_splice(pipe[0], ptr::null_mut(), source, ptr::null_mut(), 1, 0) } == -1 && errno() == EOWNERDEAD
                && unsafe { dup(source) } == -1 && errno() == EOWNERDEAD
                && unsafe { dup2(alias, source) } == -1 && errno() == EOWNERDEAD
                && unsafe { dup2(alias, epfd) } == -1 && errno() == EOWNERDEAD
                && unsafe { close(alias) } == 0 && unsafe { close(target) } == 0
                && unsafe { close(source) } == -1 && errno() == EOWNERDEAD
                && unsafe { close(epfd) } == -1 && errno() == EOWNERDEAD
                && unsafe { read(source, ptr::null_mut(), 0) } == -1 && errno() == EOWNERDEAD
                && unsafe { readiness::epoll_wait(epfd, &mut event, 1, 0) } == -1 && errno() == EOWNERDEAD
                && FD_MUTATION.load(Ordering::Acquire) == -1 && NATIVE_MUTATION.with(Cell::get) == 0;
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { syscall(SYS_wait4, pid, &mut status, 0, ptr::null_mut::<rusage>()) }, pid as i64);
        resume.wait();
        assert_eq!(worker.join().unwrap(), Ok(target as i64));
        readiness::close_epoll(epfd).unwrap();
        let mut tokens = TOKENS.lock().unwrap();
        for fd in [source, target, epfd, pipe[0], pipe[1]] { tokens.remove(&fd); unsafe { syscall(SYS_close, fd); } }
        assert_eq!(status, 0, "fork child failed or timed out: {status}");
    }

    #[test]
    fn native_reader_dup_timeout_peek_token_addr_and_fork_checks() {
        let (fd, t) = token(SOCK_CLOEXEC).unwrap();
        install(fd, t, 983).unwrap();
        let mut tokens = TOKENS.lock().unwrap();
        let native = NativeMutation::enter().unwrap();
        assert_eq!((unsafe { close(fd) }, errno()), (-1, EDEADLK));
        drop(native);
        tokens.remove(&fd);
        unsafe { syscall(SYS_close, fd); }
        let efd = unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 };
        let (alias, registered) = duplicate_registered(efd, None, SYS_dup as i32, 0).unwrap();
        assert!(!registered);
        drop(tokens);
        unsafe { assert_eq!((close(alias as i32), close(efd)), (0, 0)); }
        for (v, want) in [([0, 1], Ok(1)), ([-1, 0], Ok(0)), ([1, -1], Err(EDOM)), ([1, 1_000_000], Err(EDOM)), ([i64::MAX, 0], Err(EINVAL))] {
            assert_eq!(timeout_micros(v), want);
        }
        let mut dl = Deadline { start: std::time::Instant::now(), budget: Some(std::time::Duration::from_micros(u64::MAX)) };
        assert!(dl.left().unwrap().is_some_and(|left| left > std::time::Duration::from_secs(1 << 40)));
        dl.budget = Some(std::time::Duration::from_millis(20));
        std::thread::sleep(std::time::Duration::from_millis(35));
        assert_eq!((dl.left(), dl.left()), (Err(EAGAIN), Err(EAGAIN)));
        let (tfd, tok) = token(SOCK_CLOEXEC | SOCK_NONBLOCK).unwrap();
        assert!(tok.matches(tfd) && (unsafe { syscall(SYS_fcntl, tfd, F_GETFD) } & FD_CLOEXEC as i64) != 0);
        unsafe { syscall(SYS_close, tfd); }
        let other = unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 };
        assert!(!tok.matches(tfd) && other >= 0 && !tok.matches(other));
        unsafe { syscall(SYS_close, other); }
        let addr: SocketAddr = "10.73.0.2:16379".parse().unwrap();
        let (mut out, mut n) = ([0u8; 16], 16);
        unsafe { output_addr(addr, out.as_mut_ptr().cast(), &mut n).unwrap(); }
        assert_eq!((n, unsafe { address(out.as_ptr().cast(), n).unwrap() }), (16, addr));
        (n, out) = (2, [0x55; 16]);
        unsafe { output_addr(addr, out.as_mut_ptr().cast(), &mut n).unwrap(); }
        assert!(n == 16 && out[2..].iter().all(|&b| b == 0x55) && unsafe { address(ptr::null(), 16) } == Err(EFAULT));
    }

    #[cfg(feature = "linux")]
    #[test]
    fn staged_peek_rollback_shared_input_and_nonblocking_contention() {
        if !run_child("tests::staged_peek_rollback_shared_input_and_nonblocking_contention", "NTCP_TEST_SHARED_INPUT_CHILD") { return; }
        let wire = crate::test_support::mock_abi::Wire::start_default(u32::MAX, true, false);
        let (fd, mut h) = wire.connected_pair(&[]);
        let alias = unsafe { dup(fd) };
        let id = owned(fd).unwrap().unwrap();
        let unread = || call(id, Op::Available).unwrap().value;
        wire.inject_peer_and_flush(h, &[], b"abcdef");
        let mut out = [0u8; 8];
        for d in [fd, alias] {
            assert_eq!((unsafe { recv(d, out.as_mut_ptr().cast(), 6, MSG_PEEK | MSG_DONTWAIT) }, &out[..6]), (6, &b"abcdef"[..]));
        }
        let mut len = 16;
        let res = unsafe { recvfrom(fd, out.as_mut_ptr().cast(), 3, MSG_DONTWAIT, ptr::dangling_mut(), &mut len) };
        assert_eq!((res, errno(), unread()), (-1, EFAULT, 6));
        assert_eq!((unsafe { recv(alias, out.as_mut_ptr().cast(), 3, MSG_DONTWAIT) }, &out[..3]), (3, &b"abc"[..]));
        assert_eq!((unsafe { recv(fd, out.as_mut_ptr().cast(), 3, MSG_PEEK | MSG_DONTWAIT) }, &out[..3]), (3, &b"def"[..]));
        assert_eq!((unsafe { recv(fd, out.as_mut_ptr().cast(), 3, MSG_DONTWAIT) }, unread()), (3, 0));
        call(id, Op::Flags(F_SETFL, 0)).unwrap();
        let reader = std::thread::spawn(move || {
            let mut byte = 0u8;
            (unsafe { recv(alias, (&raw mut byte).cast(), 1, 0) }, byte)
        });
        let input = get_input(fd, id).unwrap();
        while input.try_lock().is_ok() { std::thread::yield_now(); }
        assert_eq!((unsafe { recv(fd, out.as_mut_ptr().cast(), 1, MSG_DONTWAIT) }, errno()), (-1, EAGAIN));
        h.sequence += 6;
        wire.inject_peer(h, &[], b"g");
        assert_eq!(reader.join().unwrap(), (1, b'g'));
        for d in [fd, alias] { assert_eq!(unsafe { close(d) }, 0); }
    }

    #[test]
    fn internal_close_dup_negative_optlen_and_zero_splice_validation() {
        if !run_child(
            "tests::internal_close_dup_negative_optlen_and_zero_splice_validation",
            "NTCP_TEST_INTERNAL_ABI_CHILD",
        ) {
            return;
        }
        // internal == 1 close() and dup() bypass directly without EDEADLK even while FD_MUTATION is locked.
        let efd = unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 };
        assert!(efd >= 0);
        let _mut = Mutation::enter();
        let old = set_internal(true);
        let d = unsafe { dup(efd) };
        assert!(d >= 0);
        assert_eq!(unsafe { close(d) }, 0);
        assert_eq!(unsafe { close(efd) }, 0);
        set_internal(old);
        drop(_mut);

        assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
        let (fd, _) = new_in_memory(SOCK_NONBLOCK);

        // Negative optlen rejected unconditionally across option levels.
        let val = 1i32;
        for (lvl, opt) in [
            (SOL_SOCKET, SO_REUSEADDR),
            (SOL_SOCKET, SO_LINGER),
            (SOL_SOCKET, SO_RCVTIMEO),
            (IPPROTO_IP, IP_TOS),
            (IPPROTO_TCP, TCP_NODELAY),
        ] {
            for neg in [u32::MAX, 1u32 << 31] {
                assert_eq!((unsafe { ntcp_managed_setsockopt(fd, lvl, opt, (&val as *const i32).cast(), neg) }, errno()), (-1, EINVAL), "set {lvl}/{opt}");
                let (mut out, mut len) = ([0u8; 16], neg);
                assert_eq!((unsafe { ntcp_managed_getsockopt(fd, lvl, opt, out.as_mut_ptr().cast(), &mut len) }, errno()), (-1, EINVAL), "get {lvl}/{opt}");
            }
        }

        // n == 0 splice validates bad fds, non-pipe fds, offsets, and bad flags.
        let mut p = [-1; 2];
        assert_eq!(unsafe { syscall(SYS_pipe2, p.as_mut_ptr(), O_CLOEXEC) }, 0);
        assert_eq!((unsafe { file_transfer::ntcp_managed_splice(-1, ptr::null_mut(), fd, ptr::null_mut(), 0, 0) }, errno()), (-1, EBADF));
        assert_eq!((unsafe { file_transfer::ntcp_managed_splice(fd, ptr::null_mut(), -1, ptr::null_mut(), 0, 0) }, errno()), (-1, EBADF));
        assert_eq!((unsafe { file_transfer::ntcp_managed_splice(p[1], ptr::null_mut(), fd, ptr::null_mut(), 0, 0) }, errno()), (-1, EBADF));
        assert_eq!((unsafe { file_transfer::ntcp_managed_splice(fd, ptr::null_mut(), p[0], ptr::null_mut(), 0, 0) }, errno()), (-1, EBADF));
        assert_eq!((unsafe { file_transfer::ntcp_managed_splice(p[0], ptr::null_mut(), fd, ptr::null_mut(), 0, 0x8000_0000) }, errno()), (-1, EINVAL));
        assert_eq!(unsafe { file_transfer::ntcp_managed_splice(p[0], ptr::null_mut(), fd, ptr::null_mut(), 0, 0) }, 0);
        assert_eq!(unsafe { file_transfer::ntcp_managed_splice(fd, ptr::null_mut(), p[1], ptr::null_mut(), 0, 0) }, 0);

        // recvfrom / recvmsg validate args and fail without clobbering caller's addr buffer.
        let mut peer: sockaddr_in = unsafe { std::mem::zeroed() };
        peer.sin_port = 0x1234;
        let mut alen = std::mem::size_of::<sockaddr_in>() as socklen_t;
        let mut buf = [0u8; 8];
        assert_eq!((unsafe { ntcp_managed_recvfrom(fd, buf.as_mut_ptr().cast(), buf.len(), MSG_DONTWAIT, (&raw mut peer).cast(), &mut alen) }, errno()), (-1, ENOTCONN));
        assert_eq!(peer.sin_port, 0x1234);
        let mut msg: msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut peer).cast();
        msg.msg_namelen = alen;
        msg.msg_iovlen = 2000;
        assert_eq!((unsafe { ntcp_managed_recvmsg(fd, &mut msg, MSG_DONTWAIT) }, errno()), (-1, EINVAL));
        assert_eq!(peer.sin_port, 0x1234);

        // getsockopt(SO_ERROR) must not consume the error on EFAULT (null/unmapped val or read-only len).
        let (efd_sock, id_err) = new_in_memory(SOCK_NONBLOCK);
        let ro = unsafe { mmap(ptr::null_mut(), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
        assert_ne!(ro, MAP_FAILED);
        unsafe { *ro.cast::<socklen_t>() = 4; assert_eq!(mprotect(ro, 4096, PROT_READ), 0); }
        let no_acc = unsafe { mmap(ptr::null_mut(), 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
        assert_ne!(no_acc, MAP_FAILED);
        let mut elen: socklen_t = 4;
        let mut ev = -1i32;
        assert_eq!((unsafe { ntcp_managed_getsockopt(efd_sock, SOL_SOCKET, SO_ERROR, ptr::null_mut(), &mut elen) }, errno()), (-1, EFAULT));
        assert_eq!((unsafe { ntcp_managed_getsockopt(efd_sock, SOL_SOCKET, SO_ERROR, no_acc, &mut elen) }, errno()), (-1, EFAULT));
        assert_eq!((unsafe { ntcp_managed_getsockopt(efd_sock, SOL_SOCKET, SO_ERROR, (&raw mut ev).cast(), ro.cast()) }, errno()), (-1, EFAULT));
        let _ = id_err;
        unsafe { assert_eq!((munmap(ro, 4096), munmap(no_acc, 4096), close(efd_sock)), (0, 0, 0)); }

        unsafe {
            assert_eq!(close(p[0]), 0);
            assert_eq!(close(p[1]), 0);
            assert_eq!(close(fd), 0);
        }
    }

    #[test]
    fn fork_inherited_socket_fails_closed_without_blocking_native_files() {
        let (fd, t) = token(SOCK_CLOEXEC).unwrap();
        install(fd, t, 991).unwrap();
        PID.store(unsafe { syscall(SYS_getpid) as i32 }, Ordering::Release);
        let mut pipes = [-1; 2];
        assert_eq!(unsafe { syscall(SYS_pipe2, pipes.as_mut_ptr(), O_CLOEXEC) }, 0);
        let pid = unsafe { syscall(SYS_fork) };
        assert!(pid >= 0);
        if pid == 0 {
            let mut byte = 0u8;
            let ok = unsafe { read(fd, (&mut byte as *mut u8).cast(), 1) } == -1 && errno() == EOWNERDEAD
                && unsafe { write(pipes[1], (&byte as *const u8).cast(), 1) } == 1;
            unsafe { syscall(SYS_exit_group, if ok { 0 } else { 1 }); }
            unreachable!();
        }
        let mut status = 0;
        assert_eq!((unsafe { syscall(SYS_wait4, pid, &mut status, 0, ptr::null_mut::<rusage>()) }, status), (pid, 0));
        TOKENS.lock().unwrap().remove(&fd);
        unsafe { syscall(SYS_close, fd); syscall(SYS_close, pipes[0]); syscall(SYS_close, pipes[1]); }
    }

    #[test]
    fn sockets_and_epolls_beyond_512_through_the_abi() {
        if !run_child("tests::sockets_and_epolls_beyond_512_through_the_abi", "NTCP_TEST_CAP_ABI_CHILD") { return; }
        assert!(raise_nofile(8192), "RLIMIT_NOFILE below 8192");
        IN_MEMORY_SOCKET.with(|p| p.set(true));
        assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
        const SOCKETS: usize = 1500;
        const EPOLLS: usize = 600;
        let fds: Vec<i32> = (0..SOCKETS).map(|i| {
            let fd = unsafe { ntcp_managed_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) };
            assert!(fd >= 0, "socket {i}: errno {}", errno());
            fd
        }).collect();
        let epoll = || { let e = unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 }; assert!(e >= 0); e };
        let register = |epfd: i32, fd: i32| {
            let mut ev = epoll_event { events: (EPOLLIN | EPOLLOUT) as u32, u64: fd as u64 };
            assert_eq!(unsafe { readiness::ntcp_managed_epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) }, 0);
        };
        let all = epoll();
        for &fd in &fds { register(all, fd); }
        let small: Vec<i32> = (0..EPOLLS).map(|i| { let e = epoll(); register(e, fds[i % SOCKETS]); e }).collect();
        let wait = |epfd: i32| {
            let mut out = [epoll_event { events: 0, u64: 0 }; 16];
            let n = unsafe { readiness::ntcp_managed_epoll_wait(epfd, out.as_mut_ptr(), 16, 0) };
            assert!(n >= 0);
            out[..n as usize].iter().map(|e| (e.events, e.u64)).collect::<Vec<_>>()
        };
        assert!(wait(all).is_empty());
        let changed = fds[SOCKETS - 1 - EPOLLS / 2];
        let peer = sockaddr_v4(std::net::Ipv4Addr::new(10, 73, 0, 9), 80);
        assert_eq!((unsafe { ntcp_managed_connect(changed, (&peer as *const sockaddr_in).cast(), std::mem::size_of::<sockaddr_in>() as socklen_t) }, errno()), (-1, EINPROGRESS));
        assert_eq!(unsafe { ntcp_managed_shutdown(changed, SHUT_RDWR) }, 0);
        for _ in 0..2 {
            let ev = wait(all);
            assert!(ev.len() == 1 && ev[0].1 == changed as u64 && ev[0].0 & EPOLLHUP as u32 != 0);
        }
        for (i, &epfd) in small.iter().enumerate() { assert_eq!(wait(epfd).len(), usize::from(fds[i % SOCKETS] == changed)); }
        for fd in fds.into_iter().chain(small).chain([all]) { assert_eq!(unsafe { ntcp_managed_close(fd) }, 0); }
    }
}

boundary_entry!(read, "ntcp_c_read", (fd: i32, p: *mut c_void, n: usize) -> ssize_t);
boundary_entry!(write, "ntcp_c_write", (fd: i32, p: *const c_void, n: usize) -> ssize_t);
boundary_entry!(readv, "ntcp_c_readv", (fd: i32, v: *const iovec, n: i32) -> ssize_t);
boundary_entry!(writev, "ntcp_c_writev", (fd: i32, v: *const iovec, n: i32) -> ssize_t);
boundary_entry!(send, "ntcp_c_send", (fd: i32, p: *const c_void, n: usize, flags: i32) -> ssize_t);
boundary_entry!(recv, "ntcp_c_recv", (fd: i32, p: *mut c_void, n: usize, flags: i32) -> ssize_t);
boundary_entry!(sendto, "ntcp_c_sendto", (fd: i32, p: *const c_void, n: usize, flags: i32, addr: *const sockaddr, len: socklen_t) -> ssize_t);
boundary_entry!(recvfrom, "ntcp_c_recvfrom", (fd: i32, p: *mut c_void, n: usize, flags: i32, addr: *mut sockaddr, len: *mut socklen_t) -> ssize_t);
boundary_entry!(sendmsg, "ntcp_c_sendmsg", (fd: i32, p: *const msghdr, flags: i32) -> ssize_t);
boundary_entry!(recvmsg, "ntcp_c_recvmsg", (fd: i32, p: *mut msghdr, flags: i32) -> ssize_t);
boundary_entry!(accept, "ntcp_c_accept", (fd: i32, p: *mut sockaddr, len: *mut socklen_t) -> i32);
boundary_entry!(accept4, "ntcp_c_accept4", (fd: i32, p: *mut sockaddr, len: *mut socklen_t, flags: i32) -> i32);
boundary_entry!(connect, "ntcp_c_connect", (fd: i32, p: *const sockaddr, len: socklen_t) -> i32);
boundary_entry!(close, "ntcp_c_close", (fd: i32) -> i32);
boundary_entry!(__read_chk, "ntcp_c___read_chk", (fd: i32, p: *mut c_void, n: usize, size: usize) -> ssize_t);
boundary_entry!(__recv_chk, "ntcp_c___recv_chk", (fd: i32, p: *mut c_void, n: usize, size: usize, flags: i32) -> ssize_t);
boundary_entry!(__recvfrom_chk, "ntcp_c___recvfrom_chk", (fd: i32, p: *mut c_void, n: usize, size: usize, flags: i32, addr: *mut sockaddr, len: *mut socklen_t) -> ssize_t);

#[unsafe(no_mangle)]
pub extern "C" fn ntcp_boundary_fd(fd: i32) -> i32 { inherited(&SOCKET_FDS, fd) as i32 }
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_boundary_epoll(fd: i32) -> i32 { readiness::tracked_epoll(fd) as i32 }
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_boundary_epoll_close(fd: i32) -> i32 { readiness::closing_epoll(fd) as i32 }
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_stdio_id(fd: i32) -> u64 {
    let mut id = 0;
    ffi(|| { id = owned(fd)?.unwrap_or(0); Ok(0) });
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_stdio_valid(fd: i32, id: u64) -> i32 {
    ffi(|| if owned(fd)? == Some(id) { Ok(0) } else { Err(EBADF) }) as i32
}
#[unsafe(no_mangle)]
pub extern "C" fn ntcp_boundary_socket(domain: i32, kind: i32) -> i32 {
    ffi(|| Ok(([AF_INET, AF_INET6].contains(&domain) && kind & 0xf == SOCK_STREAM && configured()?) as i64)) as i32
}
boundary_entry!(socket, "ntcp_c_socket", (domain: i32, kind: i32, protocol: i32) -> i32);
boundary_entry!(bind, "ntcp_c_bind", (fd: i32, p: *const sockaddr, len: socklen_t) -> i32);
boundary_entry!(listen, "ntcp_c_listen", (fd: i32, backlog: i32) -> i32);
boundary_entry!(shutdown, "ntcp_c_shutdown", (fd: i32, how: i32) -> i32);
boundary_entry!(getsockname, "ntcp_c_getsockname", (fd: i32, p: *mut sockaddr, len: *mut socklen_t) -> i32);
boundary_entry!(getpeername, "ntcp_c_getpeername", (fd: i32, p: *mut sockaddr, len: *mut socklen_t) -> i32);
boundary_entry!(setsockopt, "ntcp_c_setsockopt", (fd: i32, level: i32, name: i32, p: *const c_void, len: socklen_t) -> i32);
boundary_entry!(getsockopt, "ntcp_c_getsockopt", (fd: i32, level: i32, name: i32, p: *mut c_void, len: *mut socklen_t) -> i32);
boundary_entry!(dup, "ntcp_c_dup", (fd: i32) -> i32);
boundary_entry!(dup2, "ntcp_c_dup2", (fd: i32, new: i32) -> i32);
boundary_entry!(dup3, "ntcp_c_dup3", (fd: i32, new: i32, flags: i32) -> i32);

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod abi_tests;

#[cfg(all(test, feature = "linux"))]
mod fast_open_abi_tests;

#[cfg(all(test, feature = "linux"))]
mod held_memory_tests;

#[cfg(all(test, feature = "linux"))]
mod runtime_stress_tests;
