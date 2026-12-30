use crate::*;
use bell::Bell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

const EVENTS: usize = 4096;
/// The size of the kernel's signal set. A plain `8` would be a 32-bit argument of `syscall`,
/// and the kernel reads all 64 bits.
const SIGSET: usize = 8;
const CHUNK: usize = 512;

#[derive(Clone, Copy)]
struct Registration {
    id: u64,
    generation: u64,
    armed: bool,
    events: u32,
    data: u64,
    seen: Option<[u64; 5]>,
    exclusive_grant: u32,
    exclusive_seen: [Option<u64>; 5],
    queued: bool,
}

fn eligible_bits(r: &Registration, ready: u32, observed: [u64; 5]) -> u32 {
    if r.events & EPOLLEXCLUSIVE as u32 == 0 {
        return if r.events & EPOLLET as u32 == 0 || socket_options::edge_changed(ready, r.seen, observed) {
            ready
        } else {
            0
        };
    }
    socket_options::EDGE_BITS.iter().enumerate().fold(0, |bits, (i, &bit)| {
        let bit = bit as u32;
        let dist = r.exclusive_seen[i].map(|s| observed[i].wrapping_sub(s));
        let cur = dist.is_none_or(|d| d < (1 << 63));
        let chg = dist.is_none_or(|d| d != 0 && d < (1 << 63));
        let lvl = r.events & EPOLLET as u32 == 0 && r.exclusive_grant & bit != 0;
        if ready & bit != 0 && cur && (chg || lvl) { bits | bit } else { bits }
    })
}

#[derive(Default)]
struct Epoll {
    /// The descriptors that name it: `dup` makes more than one.
    names: BTreeSet<i32>,
    tracked: Option<Tracked>,
    regs: BTreeMap<(i32, u64), Registration>,
    generation: u64,
    ready: VecDeque<((i32, u64), u64)>,
    changes: u64,
    native_first: bool,
}
/// What an epoll has once a socket of ours has joined it, or an epoll with one. From then on
/// the waits on it are ours.
struct Tracked {
    dev: dev_t,
    ino: ino_t,
    bell: Arc<Bell>,
}

impl Epoll {
    fn queued(&self, key: (i32, u64), generation: u64) -> Option<&Registration> {
        self.regs.get(&key).filter(|r| r.queued && r.generation == generation)
    }
    fn compact(&mut self) {
        if self.ready.len() > 2 * self.regs.len() + 64 {
            let regs = &self.regs;
            self.ready.retain(|&(k, g)| regs.get(&k).is_some_and(|r| r.queued && r.generation == g));
        }
    }
}
impl Tracked {
    fn matches(&self, fd: i32) -> bool {
        let mut st: stat = unsafe { std::mem::zeroed() };
        unsafe { syscall(SYS_fstat, fd, &mut st) == 0 && st.st_dev == self.dev && st.st_ino == self.ino }
    }
}

/// The epolls that need more than the kernel's part. Each has a key of its own.
struct Registry {
    epolls: BTreeMap<u64, Epoll>,
    names: BTreeMap<i32, u64>,
    watched: BTreeSet<bell::Place>,
    /// Epolls in epolls, as (inner, outer).
    nested: BTreeSet<(u64, u64)>,
    next: u64,
}

impl Registry {
    const fn new() -> Self {
        Self { epolls: BTreeMap::new(), names: BTreeMap::new(), watched: BTreeSet::new(), nested: BTreeSet::new(), next: 0 }
    }
    fn span(id: u64) -> std::ops::RangeInclusive<bell::Place> {
        (id, 0, i32::MIN)..=(id, u64::MAX, i32::MAX)
    }
    fn each_watcher(&mut self, id: u64, mut f: impl FnMut(u64, i32, &mut Registration)) {
        for &(_, key, fd) in self.watched.range(Self::span(id)) {
            let r = self.epolls.get_mut(&key).and_then(|ep| ep.regs.get_mut(&(fd, id))).expect("indexed epoll registration");
            f(key, fd, r);
        }
    }
    fn tracked(&self, fd: i32) -> Option<(u64, &Tracked)> {
        let &key = self.names.get(&fd)?;
        Some((key, self.epolls[&key].tracked.as_ref()?))
    }
    fn bell(&self, key: u64) -> Result<&Arc<Bell>> {
        Ok(&self.epolls.get(&key).and_then(|ep| ep.tracked.as_ref()).ok_or(EBADF)?.bell)
    }
    fn name(&mut self, fd: i32, key: u64) -> Result<()> {
        self.forget(fd);
        NAMED.insert(fd)?;
        let ep = self.epolls.get_mut(&key).expect("known epoll");
        if ep.tracked.is_some() && let Err(e) = EPOLL_FDS.insert(fd) {
            NAMED.remove(fd);
            return Err(e);
        }
        ep.names.insert(fd);
        self.names.insert(fd, key);
        Ok(())
    }
    /// The epoll behind a descriptor, which may be new to us.
    fn epoll(&mut self, fd: i32) -> Result<u64> {
        if let Some(&key) = self.names.get(&fd) { return Ok(key); }
        let key = self.next;
        self.epolls.insert(key, Epoll::default());
        if let Err(e) = self.name(fd, key) {
            self.epolls.remove(&key);
            return Err(e);
        }
        self.next += 1;
        Ok(key)
    }
    /// Makes the waits on an epoll ours, and those on the epolls that contain it.
    fn track(&mut self, key: u64, fd: i32) -> Result<()> {
        let ep = self.epolls.get_mut(&key).expect("known epoll");
        if ep.tracked.is_some() { return Ok(()); }
        let mut st: stat = unsafe { std::mem::zeroed() };
        raw(unsafe { syscall(SYS_fstat, fd, &mut st) })?;
        // The names come first: who hears the bell must find that the epoll is ours.
        let hung = ep.names.iter().try_for_each(|&name| EPOLL_FDS.insert(name)).and_then(|()| Bell::hang(fd));
        match hung {
            Ok(bell) => ep.tracked = Some(Tracked { dev: st.st_dev, ino: st.st_ino, bell }),
            Err(e) => {
                for &name in &ep.names { EPOLL_FDS.remove(name); }
                return Err(e);
            }
        }
        let outer: Vec<_> = self.nested.range((key, 0)..=(key, u64::MAX)).map(|&(_, outer)| outer).collect();
        if !outer.is_empty() { self.bell(key)?.nest(); }
        for outer in outer {
            let fd = *self.epolls[&outer].names.first().expect("a known epoll has a name");
            self.track(outer, fd)?;
        }
        Ok(())
    }
    fn register(&mut self, epoll: u64, key: (i32, u64), r: Registration) -> Result<()> {
        let ep = self.epolls.get_mut(&epoll).expect("tracked epoll");
        if ep.regs.contains_key(&key) {
            return Err(EEXIST);
        }
        ep.regs.insert(key, r);
        self.watched.insert((key.1, epoll, key.0));
        Ok(())
    }
    /// Puts a registration on the ready list. The next look tells whether it belongs there.
    fn queue(&mut self, epoll: u64, key: (i32, u64)) {
        if let Some(ep) = self.epolls.get_mut(&epoll)
            && let Some(r) = ep.regs.get_mut(&key)
            && !r.queued
        {
            r.queued = true;
            ep.ready.push_back((key, r.generation));
        }
    }
    /// Lets the runtime ring for a registration that has just been armed.
    fn arm(&mut self, epoll: u64, key: (i32, u64)) {
        self.queue(epoll, key);
        let ep = &self.epolls[&epoll];
        let bell = &ep.tracked.as_ref().expect("tracked epoll").bell;
        bell::watch((key.1, epoll, key.0), awaited_bits(ep.regs[&key].events), bell);
    }
    fn unregister(&mut self, epoll: u64, key: (i32, u64)) -> Option<Registration> {
        let ep = self.epolls.get_mut(&epoll)?;
        let removed = ep.regs.remove(&key)?;
        self.watched.remove(&(key.1, epoll, key.0));
        bell::unwatch((key.1, epoll, key.0));
        if ep.regs.is_empty() && let Some(tracked) = &ep.tracked { tracked.bell.silence(); }
        Some(removed)
    }
    /// A descriptor has gone, and with the last one the epoll.
    fn forget(&mut self, fd: i32) {
        let Some(key) = self.names.remove(&fd) else { return };
        NAMED.remove(fd);
        EPOLL_FDS.remove(fd);
        let ep = self.epolls.get_mut(&key).expect("known epoll");
        ep.names.remove(&fd);
        if ep.names.is_empty() { self.remove(key); }
    }
    fn remove(&mut self, key: u64) {
        let Some(ep) = self.epolls.remove(&key) else { return };
        self.nested.retain(|&(inner, outer)| inner != key && outer != key);
        for &(fd, id) in ep.regs.keys() {
            self.watched.remove(&(id, key, fd));
            bell::unwatch((id, key, fd));
        }
        for r in ep.regs.values().filter(|r| r.exclusive_grant != 0) { release_exclusive(self, r.id); }
    }
}

/// Descriptors of epolls from `epoll_create*`. They cost a program that never uses a socket of
/// ours this entry and nothing else.
static KNOWN: FdTable = FdTable::new();
/// Descriptors of the epolls in the registry.
static NAMED: FdTable = FdTable::new();
/// Those of tracked epolls.
static EPOLL_FDS: FdTable = FdTable::new();
static EPOLLS: Mutex<Registry> = Mutex::new(Registry::new());

pub fn tracked_epoll(fd: i32) -> bool {
    inherited(&EPOLL_FDS, fd)
}
/// The key of a tracked epoll.
fn tracked_key(fd: i32) -> Result<Option<u64>> {
    if !tracked_epoll(fd) {
        return Ok(None);
    }
    mutation_context()?;
    Ok(EPOLLS.lock().map_err(|_| EIO)?.tracked(fd).map(|(key, _)| key))
}
/// Whether we can keep books: not in a signal handler that has interrupted us, `depth` calls
/// deep, and not in a forked child, which has the descriptors but not our threads.
fn undisturbed(depth: usize) -> bool { DEPTH.with(Cell::get) <= depth && !child() }

/// For `dup`: an epoll whose descriptors we follow.
pub fn known_epoll(fd: i32) -> bool {
    tracked_epoll(fd) || (inherited(&KNOWN, fd) || inherited(&NAMED, fd)) && undisturbed(1)
}
pub fn dup_epoll(fd: i32, new: i32) -> Result<()> {
    let mut map = EPOLLS.lock().map_err(|_| EIO)?;
    let key = map.epoll(fd)?;
    map.name(new, key)
}
/// For `close`: whether it needs `close_epoll`. If not, forgets the descriptor.
pub fn closing_epoll(fd: i32) -> bool {
    if tracked_epoll(fd) || inherited(&NAMED, fd) && undisturbed(0) { return true; }
    // A vfork child closes a descriptor of its own, but this table is its parent's.
    if inherited(&KNOWN, fd) && !child() { KNOWN.remove(fd); }
    false
}
pub fn close_epoll(fd: i32) -> Result<()> {
    KNOWN.remove(fd);
    if !inherited(&NAMED, fd) {
        return Ok(());
    }
    mutation_context()?;
    EPOLLS.lock().map_err(|_| EIO)?.forget(fd);
    Ok(())
}
fn created_epoll(fd: c_long) -> Result<i64> {
    let fd = raw(fd)? as i32;
    if !matches!(CONFIG.get(), Some(Ok(None))) {
        // A name that the program has closed behind our back.
        if inherited(&NAMED, fd) && undisturbed(1) { close_epoll(fd)?; }
        if let Err(e) = KNOWN.insert(fd) {
            unsafe { syscall(SYS_close, fd); }
            return Err(e);
        }
    }
    Ok(fd as i64)
}
/// Follows an epoll that has joined or left another one.
fn nest(outer_fd: i32, op: i32, inner_fd: i32) -> Result<()> {
    let mut map = EPOLLS.lock().map_err(|_| EIO)?;
    let (inner, outer) = (map.epoll(inner_fd)?, map.epoll(outer_fd)?);
    match op {
        EPOLL_CTL_ADD => {
            map.nested.insert((inner, outer));
            if let Some(tracked) = &map.epolls[&inner].tracked {
                tracked.bell.nest();
                map.track(outer, outer_fd)?;
            }
        }
        EPOLL_CTL_DEL => { map.nested.remove(&(inner, outer)); }
        _ => (),
    }
    Ok(())
}

pub fn closed(id: u64) {
    if let Ok(mut map) = EPOLLS.lock() {
        let watchers: Vec<_> = map.watched.range(Registry::span(id)).copied().collect();
        for (_, key, fd) in watchers {
            map.unregister(key, (fd, id));
        }
    }
}

fn claim_exclusive(map: &mut Registry, epoll: u64, key: (i32, u64), observed: [u64; 5], ready: u32) {
    map.each_watcher(key.1, |other, fd, r| {
        if r.events & EPOLLEXCLUSIVE as u32 == 0 {
            return;
        }
        for (i, &bit) in socket_options::EDGE_BITS.iter().enumerate() {
            let bit = bit as u32;
            if ready & bit == 0 || r.exclusive_seen[i].is_some_and(|s| observed[i].wrapping_sub(s) >= (1 << 63)) {
                continue;
            }
            r.exclusive_seen[i] = Some(observed[i]);
            if (other, fd) == (epoll, key.0) {
                r.exclusive_grant |= bit;
            } else {
                r.exclusive_grant &= !bit;
            }
        }
    });
}

fn release_exclusive(map: &mut Registry, id: u64) {
    let mut reopened = Vec::new();
    map.each_watcher(id, |epoll, fd, r| {
        if r.events & EPOLLEXCLUSIVE as u32 != 0 {
            r.seen = None;
            r.exclusive_grant = 0;
            r.exclusive_seen = [None; 5];
            reopened.push((epoll, (fd, id)));
        }
    });
    for (epoll, key) in reopened {
        map.queue(epoll, key);
        bell::renew((key.1, epoll, key.0));
    }
}

/// The bits of a socket's readiness that a registration waits for. EPOLLRDNORM and
/// EPOLLWRNORM are other names of EPOLLIN and EPOLLOUT; bits that TCP never has are kept
/// and never come, as on Linux.
const ALIASES: [(u32, u32); 2] = [(EPOLLIN as u32, EPOLLRDNORM as u32), (EPOLLOUT as u32, EPOLLWRNORM as u32)];
fn awaited_bits(events: u32) -> u32 {
    let always = events | (EPOLLERR | EPOLLHUP) as u32;
    ALIASES.iter().fold(always, |bits, &(bit, alias)| if events & alias != 0 { bits | bit } else { bits })
}
fn reported_bits(events: u32, ready: u32) -> u32 {
    let named = ALIASES.iter().fold(ready, |bits, &(bit, alias)| if ready & bit != 0 { bits | alias } else { bits });
    named & (events | (EPOLLERR | EPOLLHUP) as u32)
}

/// All signals blocked, but for those of faults: blocking them would turn a handled fault
/// into the end of the process.
pub(crate) struct HeldSignals(u64);
impl HeldSignals {
    pub(crate) fn hold() -> Result<Self> {
        const FAULTS: [i32; 6] = [SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP, SIGSYS];
        let all = !FAULTS.iter().fold(0u64, |set, sig| set | 1 << (sig - 1));
        let mut old = 0u64;
        raw(unsafe { syscall(SYS_rt_sigprocmask, SIG_BLOCK, &all, &mut old, SIGSET) })?;
        Ok(Self(old))
    }
}
impl Drop for HeldSignals {
    fn drop(&mut self) {
        unsafe { syscall(SYS_rt_sigprocmask, SIG_SETMASK, &self.0, ptr::null_mut::<u64>(), SIGSET) };
    }
}

/// The signals of one call that waits for readiness. Such a call is several system calls. A
/// handler that ran between two of them would not end the wait, and it could be one that
/// the caller's mask keeps out. So signals are held from the first sleep to the end of the
/// call, and only the kernel's wait, which swaps the mask atomically, lets them in. A
/// signal before the first sleep counts as one before the call.
struct WaitSignals {
    mask: Option<u64>,
    held: Option<HeldSignals>,
}
impl WaitSignals {
    fn new(mask: *const sigset_t) -> Result<Self> {
        let mask = if mask.is_null() { None } else { Some(load(mask.cast::<u64>())?) };
        Ok(Self { mask, held: None })
    }
    /// The mask for a system call that does not sleep.
    fn passing(&self) -> *const u64 {
        self.mask.as_ref().map_or(ptr::null(), |mask| mask as *const u64)
    }
    /// The mask for a system call that sleeps.
    fn sleeping(&mut self) -> Result<*const u64> {
        if self.held.is_none() { self.held = Some(HeldSignals::hold()?); }
        Ok(self.mask.as_ref().or(self.held.as_ref().map(|held| &held.0)).unwrap())
    }
}

/// Milliseconds until the deadline for `epoll_pwait`, rounded up; -1 without one.
fn wait_ms(deadline: Option<Instant>) -> i32 {
    deadline.map_or(-1, |d| {
        d.saturating_duration_since(Instant::now()).as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
    })
}

fn wait_slice_timespec(deadline: Option<Instant>, immediate: bool, max: Duration) -> timespec {
    let slice = if immediate {
        Duration::ZERO
    } else if let Some(d) = deadline {
        d.saturating_duration_since(Instant::now()).min(max)
    } else {
        max
    };
    timespec { tv_sec: slice.as_secs() as time_t, tv_nsec: slice.subsec_nanos() as i64 }
}

fn validate_epfd(epfd: i32) -> Result<()> {
    let probe = raw(unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) })? as i32;
    let empty = epoll_event { events: 0, u64: 0 };
    let validated = raw(unsafe { syscall(SYS_epoll_ctl, epfd, EPOLL_CTL_ADD, probe, &empty) });
    if validated.is_ok() {
        unsafe { syscall(SYS_epoll_ctl, epfd, EPOLL_CTL_DEL, probe, ptr::null::<epoll_event>()); }
    }
    unsafe { syscall(SYS_close, probe); }
    validated.map(|_| ())
}

fn load_timespec(t: *const timespec) -> Result<Option<timespec>> {
    if t.is_null() { Ok(None) } else { Ok(Some(load(t)?)) }
}

fn load_duration(t: *const timespec) -> Result<Option<Duration>> {
    load_timespec(t)?
        .map(|t| match (u64::try_from(t.tv_sec), t.tv_nsec) {
            (Ok(seconds), nanos @ 0..1_000_000_000) => Ok(Duration::new(seconds, nanos as u32)),
            _ => Err(EINVAL),
        })
        .transpose()
}

fn milliseconds(timeout: i32) -> Option<Duration> {
    u64::try_from(timeout).ok().map(Duration::from_millis)
}

fn check_poll_size(n: nfds_t, size: usize) {
    if n > (size / std::mem::size_of::<pollfd>()) as nfds_t {
        unsafe { __chk_fail(); }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_create(size: i32) -> i32 {
    ffi(|| if size <= 0 { Err(EINVAL) } else { created_epoll(unsafe { syscall(SYS_epoll_create, size) }) }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_create1(flags: i32) -> i32 {
    ffi(|| created_epoll(unsafe { syscall(SYS_epoll_create1, flags) })) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_ctl(epfd: i32, op: i32, fd: i32, p: *mut epoll_event) -> i32 {
    // Linux allows these with EPOLLEXCLUSIVE; all other bits it takes in any combination.
    const EXCLUSIVE_BITS: u32 =
        (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLWAKEUP | EPOLLET | EPOLLEXCLUSIVE) as u32;
    ffi(|| {
        let Some(id) = owned(fd)? else {
            let epoll = known_epoll(fd);
            if epoll { mutation_context()?; }
            let done = raw(unsafe { syscall(SYS_epoll_ctl, epfd, op, fd, p) })?;
            if epoll { nest(epfd, op, fd)?; }
            return Ok(done);
        };
        if fd == epfd {
            return Err(EINVAL);
        }
        let event = if op != EPOLL_CTL_DEL {
            if p.is_null() { return Err(EFAULT); }
            load(p)?
        } else {
            epoll_event { events: 0, u64: 0 }
        };
        if event.events & EPOLLEXCLUSIVE as u32 != 0
            && (op != EPOLL_CTL_ADD || event.events & !EXCLUSIVE_BITS != 0)
        {
            return Err(EINVAL);
        }
        // Lock order: TOKENS -> EPOLLS; never held across an owner RPC.
        let tokens = TOKENS.lock().map_err(|_| EIO)?;
        if !tokens.get(&fd).is_some_and(|t| t.id == id && t.matches(fd)) {
            return Err(EBADF);
        }
        let mut map = EPOLLS.lock().map_err(|_| EIO)?;
        if map.tracked(epfd).is_some_and(|(_, tracked)| !tracked.matches(epfd)) {
            map.forget(epfd);
        }
        let tracked = map.tracked(epfd).map(|(key, _)| key);
        let epoll = if let Some(epoll) = tracked { epoll } else {
            validate_epfd(epfd)?;
            match op {
                EPOLL_CTL_ADD => {}
                EPOLL_CTL_MOD | EPOLL_CTL_DEL => return Err(ENOENT),
                _ => return Err(EINVAL),
            }
            let epoll = map.epoll(epfd)?;
            map.track(epoll, epfd)?;
            epoll
        };
        let ep = map.epolls.get_mut(&epoll).unwrap();
        ep.generation = ep.generation.wrapping_add(1);
        let key = (fd, id);
        let reg = Registration {
            id,
            generation: ep.generation,
            armed: true,
            events: event.events,
            data: event.u64,
            seen: None,
            exclusive_grant: 0,
            exclusive_seen: [None; 5],
            queued: false,
        };
        match op {
            EPOLL_CTL_ADD => { map.register(epoll, key, reg)?; map.arm(epoll, key); }
            EPOLL_CTL_MOD => {
                let r = ep.regs.get_mut(&key).ok_or(ENOENT)?;
                if r.events & EPOLLEXCLUSIVE as u32 != 0 { return Err(EINVAL); }
                *r = reg;
                map.arm(epoll, key);
            }
            EPOLL_CTL_DEL => {
                let removed = map.unregister(epoll, key).ok_or(ENOENT)?;
                if removed.exclusive_grant != 0 { release_exclusive(&mut map, removed.id); }
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }) as i32
}

#[cfg(test)]
type ReadyChangesHook = Box<dyn FnMut(u64, Vec<u64>) -> Result<Reply>>;

#[cfg(test)]
thread_local! {
    static TEST_READY_CHANGES: std::cell::RefCell<Option<ReadyChangesHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_test_ready_changes(hook: Option<ReadyChangesHook>) {
    TEST_READY_CHANGES.with(|h| *h.borrow_mut() = hook);
}

#[cfg(not(test))]
#[inline(always)]
fn ready_changes_call(since: u64, probe: Vec<u64>) -> Result<Reply> {
    runtime().and_then(|rt| rt.call(0, Op::ReadyChanges(since, probe)))
}

#[cfg(test)]
fn ready_changes_call(since: u64, probe: Vec<u64>) -> Result<Reply> {
    if let Some(res) = TEST_READY_CHANGES.with(|h| h.borrow_mut().as_mut().map(|f| f(since, probe.clone()))) {
        return res;
    }
    runtime().and_then(|rt| rt.call(0, Op::ReadyChanges(since, probe)))
}

#[derive(Default)]
struct Look {
    delivered: usize,
    /// Events are left, for a later wait or for others.
    waiting: bool,
    /// A registration came in between, so its state is still unknown.
    unprobed: bool,
    /// The bell's count when the look began.
    rings: u64,
}

/// Looks at the sockets in an epoll and writes the events of up to `room` of them to `p`.
/// `Bell::leave` must follow.
unsafe fn look(epoll: u64, p: *mut epoll_event, room: usize) -> Result<Look> {
    let (rings, since, probe) = {
        let mut map = EPOLLS.lock().map_err(|_| EIO)?;
        let rings = map.bell(epoll)?.rings();
        let ep = map.epolls.get_mut(&epoll).ok_or(EBADF)?;
        if ep.regs.is_empty() { return Ok(Look { rings, ..Look::default() }); }
        ep.compact();
        let mut ids: Vec<u64> = ep.ready.iter().filter_map(|&(k, g)| ep.queued(k, g).map(|r| r.id)).collect();
        ids.sort_unstable();
        ids.dedup();
        (rings, ep.changes, ids)
    };
    let reply = ready_changes_call(since, probe)?;
    let states: HashMap<u64, (i32, [u64; 5])> = reply.ready.iter().map(|&(id, bits, obs)| (id, (bits, obs))).collect();
    let tokens = TOKENS.lock().map_err(|_| EIO)?;
    let mut map = EPOLLS.lock().map_err(|_| EIO)?;
    if !map.epolls.contains_key(&epoll) {
        return Err(EBADF);
    }
    let woken: Vec<(i32, u64)> = if reply.value != 0 {
        map.epolls[&epoll].regs.keys().copied().collect()
    } else {
        reply.ready.iter()
            .flat_map(|&(id, ..)| map.watched.range(Registry::span(id)))
            .filter(|&&(_, w, _)| w == epoll)
            .map(|&(id, _, fd)| (fd, id))
            .collect()
    };
    for key in woken { map.queue(epoll, key); }
    let ep = map.epolls.get_mut(&epoll).unwrap();
    ep.changes = reply.timeout_us;
    enum Action { Stale, Drop, Keep, Deliver([u64; 5], u32) }
    let entries: Vec<_> = ep.ready.drain(..).collect();
    let (mut plan, mut output, mut unprobed) = (Vec::with_capacity(entries.len()), Vec::new(), false);
    for &(key, generation) in &entries {
        let Some(r) = ep.queued(key, generation) else { plan.push(Action::Stale); continue; };
        if !r.armed || !tokens.of(r.id).any(|(fd, t)| t.matches(fd)) { plan.push(Action::Drop); continue; }
        let Some(&(bits, observed)) = states.get(&r.id) else { unprobed = true; plan.push(Action::Keep); continue; };
        if bits < 0 { plan.push(Action::Drop); continue; }
        let ready = bits as u32 & awaited_bits(r.events);
        let claim = eligible_bits(r, ready, observed);
        if claim == 0 {
            plan.push(Action::Drop);
        } else if output.len() == room {
            plan.push(Action::Keep);
        } else {
            output.push(epoll_event { events: reported_bits(r.events, ready), u64: r.data });
            plan.push(Action::Deliver(observed, claim));
        }
    }
    if let Err(e) = store_array(p, &output) {
        map.epolls.get_mut(&epoll).unwrap().ready.extend(entries);
        return Err(e);
    }
    for (&(key, generation), action) in entries.iter().zip(plan) {
        match action {
            Action::Stale => (),
            Action::Drop => map.epolls.get_mut(&epoll).unwrap().regs.get_mut(&key).unwrap().queued = false,
            Action::Keep => map.epolls.get_mut(&epoll).unwrap().ready.push_back((key, generation)),
            Action::Deliver(observed, claim) => {
                if map.epolls[&epoll].regs[&key].events & EPOLLEXCLUSIVE as u32 != 0 {
                    claim_exclusive(&mut map, epoll, key, observed, claim);
                }
                let ep = map.epolls.get_mut(&epoll).unwrap();
                let r = ep.regs.get_mut(&key).unwrap();
                r.seen = Some(observed);
                if r.events & EPOLLONESHOT as u32 != 0 {
                    r.armed = false;
                    bell::unwatch((key.1, epoll, key.0));
                }
                if r.armed && r.events & EPOLLET as u32 == 0 {
                    ep.ready.push_back((key, generation));
                } else {
                    r.queued = false;
                }
            }
        }
    }
    let waiting = !map.epolls[&epoll].ready.is_empty();
    Ok(Look { delivered: output.len(), waiting, unprobed, rings })
}

/// Makes the kernel's view of an epoll exact: it is readable if one of our sockets in it has
/// an event, and otherwise only for the kernel's own part or for later news. Returns the look
/// that found this, or None if the epoll holds nothing of ours.
fn settle(epoll: u64) -> Result<Option<Look>> {
    settle_inner(epoll)?;
    loop {
        let Ok(bell) = EPOLLS.lock().map_err(|_| EIO)?.bell(epoll).cloned() else { return Ok(None) };
        let seen = match unsafe { look(epoll, ptr::null_mut(), 0) } {
            Err(EBADF) => return Ok(None),
            seen => seen?,
        };
        bell.leave(seen.waiting, false, seen.rings);
        if !seen.unprobed { return Ok(Some(seen)); }
    }
}
fn settle_inner(epoll: u64) -> Result<()> {
    let inner: Vec<u64> = {
        let map = EPOLLS.lock().map_err(|_| EIO)?;
        map.nested.iter().filter(|&&(_, outer)| outer == epoll).map(|&(inner, _)| inner).collect()
    };
    inner.into_iter().try_for_each(|inner| settle(inner).map(|_| ()))
}

/// The kernel's part of a wait: its events, and whether the bell was among them.
unsafe fn kernel_wait(epfd: i32, p: *mut epoll_event, room: usize, ms: i32, mask: *const u64) -> Result<(usize, bool)> {
    let n = raw(unsafe { syscall(SYS_epoll_pwait, epfd, p, room as i32, ms, mask, SIGSET) })?;
    Ok(unsafe { bell::take(p, n as usize) })
}

/// Waits on a tracked epoll.
unsafe fn epwait(epfd: i32, epoll: u64, p: *mut epoll_event, max: i32, timeout: Option<Duration>, mask: *const sigset_t) -> Result<i64> {
    let mut signals = WaitSignals::new(mask)?;
    if max <= 0 { return Err(EINVAL); }
    if p.is_null() { return Err(EFAULT); }
    let (bell, native_first) = {
        let mut map = EPOLLS.lock().map_err(|_| EIO)?;
        let bell = map.bell(epoll)?.clone();
        let ep = map.epolls.get_mut(&epoll).ok_or(EBADF)?;
        ep.native_first = !ep.native_first;
        (bell, ep.native_first)
    };
    let immediate = timeout == Some(Duration::ZERO);
    let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
    let cap = (max as usize).min(EVENTS);
    let (mut count, mut heard) = if native_first { unsafe { kernel_wait(epfd, p, cap, 0, ptr::null())? } } else { (0, false) };
    loop {
        if count == cap { return Ok(count as i64); }
        settle_inner(epoll)?;
        let seen = match unsafe { look(epoll, p.wrapping_add(count), cap - count) } {
            Ok(seen) => seen,
            Err(e) => {
                bell.leave(true, heard, 0);
                return if count != 0 { Ok(count as i64) } else { Err(e) };
            }
        };
        let native = count;
        count += seen.delivered;
        if native == 0 && count != 0 && count != cap
            && let Ok((n, rung)) = unsafe { kernel_wait(epfd, p.wrapping_add(count), cap - count, 0, ptr::null()) }
        {
            count += n;
            heard |= rung;
            // The edge-triggered bell alone can take the last slot ahead of a ready fd.
            // Try once before leave can ring it again. After a visible kernel event,
            // another wait could report the same level-triggered fd twice.
            if rung && n == 0 && cap - count == 1
                && let Ok((n, _)) = unsafe { kernel_wait(epfd, p.wrapping_add(count), 1, 0, ptr::null()) }
            {
                count += n;
            }
        }
        bell.leave(seen.waiting, heard, seen.rings);
        if count != 0 { return Ok(count as i64); }
        heard = false;
        if seen.unprobed { continue; }
        // Events go before signals, so a signal gets in only when there are none.
        let mask = if immediate { signals.passing() } else { signals.sleeping()? };
        let ms = if immediate { 0 } else { wait_ms(deadline) };
        (count, heard) = unsafe { kernel_wait(epfd, p, cap, ms, mask)? };
        if heard { continue; }
        if count != 0 || immediate || deadline.is_some_and(|d| Instant::now() >= d) { return Ok(count as i64); }
    }
}

/// A wait that began in the kernel, before the epoll was ours, has returned `n` events. Returns
/// how many are the program's. If there are none, the wait goes on as one of ours.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_boundary_epoll_heard(fd: i32, p: *mut epoll_event, n: i32) -> i32 {
    ffi(|| {
        let (left, heard) = unsafe { bell::take(p, n as usize) };
        if heard && let Some(epoll) = tracked_key(fd)? {
            EPOLLS.lock().map_err(|_| EIO)?.bell(epoll)?.leave(true, true, 0);
        }
        Ok(left as i64)
    }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_wait(epfd: i32, p: *mut epoll_event, max: i32, timeout: i32) -> i32 {
    unsafe { ntcp_managed_epoll_pwait(epfd, p, max, timeout, ptr::null()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_pwait(epfd: i32, p: *mut epoll_event, max: i32, timeout: i32, mask: *const sigset_t) -> i32 {
    ffi(|| if let Some(epoll) = tracked_key(epfd)? {
        unsafe { epwait(epfd, epoll, p, max, milliseconds(timeout), mask) }
    } else {
        raw(unsafe { syscall(SYS_epoll_pwait, epfd, p, max, timeout, mask, SIGSET) })
    }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_poll(p: *mut pollfd, n: nfds_t, timeout: i32) -> i32 {
    ffi(|| {
        if !SOCKET_FDS.any() || !unsafe { large_poll_virtual(p, n)? } {
            return raw(unsafe { syscall(SYS_poll, p, n, timeout) });
        }
        unsafe { poll_virtual(p, n, milliseconds(timeout), WaitSignals { mask: None, held: None }) }
    }) as i32
}

unsafe fn poll_virtual(p: *mut pollfd, n: nfds_t, timeout: Option<Duration>, mut signals: WaitSignals) -> Result<i64> {
    let count = poll_count(n)?;
    let mut original = load_array(p, count, count)?;
    let (mut owned_fds, mut epolls) = (Vec::new(), Vec::new());
    for (i, fd) in original.iter().enumerate() {
        if let Some(id) = owned(fd.fd)? { owned_fds.push((i, id)); }
        else if let Some(epoll) = tracked_key(fd.fd)? { epolls.push((i, epoll)); }
    }
    if owned_fds.is_empty() && epolls.is_empty() {
        let ts = timeout.map(|d| timespec {
            tv_sec: d.as_secs().min(time_t::MAX as u64) as time_t,
            tv_nsec: d.subsec_nanos() as i64,
        });
        let tp = ts.as_ref().map_or(ptr::null(), |t| t as *const _);
        return raw(unsafe { syscall(SYS_ppoll, p, n, tp, signals.passing(), SIGSET) });
    }
    let mut native = original.clone();
    for &(i, _) in &owned_fds { native[i].fd = -1; }
    let immediate_zero = timeout == Some(Duration::ZERO);
    let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
    loop {
        for fd in &mut original { fd.revents = 0; }
        let mut virtual_ready = false;
        for &(i, id) in &owned_fds {
            let req = original[i].events;
            let rev = if owned(original[i].fd)? != Some(id) { POLLNVAL } else { poll_events(call(id, Op::Ready)?.value, req) };
            original[i].revents = rev;
            virtual_ready |= rev != 0;
        }
        let mut quiet = Vec::new();
        for &(i, epoll) in &epolls {
            if let Some(seen) = settle(epoll)? && !seen.waiting { quiet.push((i, epoll, seen.rings)); }
        }
        // The kernel tells of an epoll at once; our sockets need a look now and then.
        let slice = if owned_fds.is_empty() { Duration::from_secs(i32::MAX as u64) } else { Duration::from_millis(1) };
        let ts = wait_slice_timespec(deadline, virtual_ready || immediate_zero, slice);
        // Events go before signals, so a signal gets in only when there are none.
        let mask = if virtual_ready { ptr::null() }
            else if immediate_zero { signals.passing() }
            else { signals.sleeping()? };
        let waited = raw(unsafe { syscall(SYS_ppoll, native.as_mut_ptr(), n, &ts, mask, SIGSET) });
        if !virtual_ready { waited?; }
        // An epoll that has rung since may be readable for news that is none after all.
        let rung = |&(i, epoll, rings): &(usize, u64, u64)| {
            native[i].revents != 0 && EPOLLS.lock().is_ok_and(|map| map.bell(epoll).is_ok_and(|bell| bell.rings() != rings))
        };
        if quiet.iter().any(rung) { continue; }
        for (o, nv) in original.iter_mut().zip(&native) { o.revents |= nv.revents; }
        let ready = original.iter().filter(|p| p.revents != 0).count();
        if ready != 0 || immediate_zero || deadline.is_some_and(|d| Instant::now() >= d) {
            store_array(p, &original)?;
            return Ok(ready as i64);
        }
    }
}

fn select_maybe_virtual(n: i32) -> bool {
    SOCKET_FDS.find_below(n, Some).or_else(|| EPOLL_FDS.find_below(n, Some)).is_some()
}

fn large_select_virtual(n: i32, sets: [*const fd_set; 3]) -> Result<bool> {
    let selected = |fd: i32| -> Result<bool> {
        for set in sets {
            if !set.is_null()
                && load(set.cast::<u64>().wrapping_add(fd as usize / 64))? & (1u64 << (fd % 64)) != 0
                && (owned(fd)?.is_some() || tracked_epoll(fd))
            {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let hit = |fd| selected(fd).map(|hit| hit.then_some(())).transpose();
    SOCKET_FDS.find_below(n, hit).or_else(|| EPOLL_FDS.find_below(n, hit)).transpose().map(|hit| hit.is_some())
}

fn copy_set(p: *mut fd_set, set: &mut fd_set, n: i32, to_user: bool) -> Result<()> {
    if !p.is_null() {
        memory((set as *mut fd_set).cast(), p.cast(), (n as usize).div_ceil(64) * 8, to_user)?;
    }
    Ok(())
}

unsafe fn select_virtual(n: i32, ptrs: [*mut fd_set; 3], timeout: Option<Duration>, signals: WaitSignals) -> Result<i64> {
    if n > FD_SETSIZE as i32 { return Err(EINVAL); }
    let mut sets: [fd_set; 3] = unsafe { std::mem::zeroed() };
    for i in 0..3 { copy_set(ptrs[i], &mut sets[i], n, false)?; }
    let masks = [POLLIN, POLLOUT, POLLPRI];
    let mut polls = Vec::new();
    for fd in 0..n {
        let mut events = 0;
        for i in 0..3 {
            if !ptrs[i].is_null() && unsafe { FD_ISSET(fd, &sets[i]) } { events |= masks[i]; }
        }
        if events != 0 { polls.push(pollfd { fd, events, revents: 0 }); }
    }
    unsafe { poll_virtual(polls.as_mut_ptr(), polls.len() as nfds_t, timeout, signals)? };
    if polls.iter().any(|p| p.revents & POLLNVAL != 0) { return Err(EBADF); }
    for i in 0..3 { if !ptrs[i].is_null() { unsafe { FD_ZERO(&mut sets[i]) }; } }
    let rev_masks = [POLLIN | POLLHUP | POLLERR, POLLOUT | POLLERR, POLLPRI];
    let mut count = 0;
    for p in polls {
        for i in 0..3 {
            if !ptrs[i].is_null() && p.events & masks[i] != 0 && p.revents & rev_masks[i] != 0 {
                unsafe { FD_SET(p.fd, &mut sets[i]) };
                count += 1;
            }
        }
    }
    for i in 0..3 { copy_set(ptrs[i], &mut sets[i], n, true)?; }
    Ok(count)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_select(n: i32, r: *mut fd_set, w: *mut fd_set, e: *mut fd_set, t: *mut timeval) -> i32 {
    ffi(|| {
        if !select_maybe_virtual(n) || !large_select_virtual(n, [r, w, e])? {
            return raw(unsafe { syscall(SYS_select, n, r, w, e, t) });
        }
        let timeout = if t.is_null() {
            None
        } else {
            let tv = load(t)?;
            if tv.tv_sec < 0 || tv.tv_usec < 0 || tv.tv_usec >= 1_000_000 { return Err(EINVAL); }
            Some(Duration::new(tv.tv_sec as u64, tv.tv_usec as u32 * 1000))
        };
        let started = Instant::now();
        let result = unsafe { select_virtual(n, [r, w, e], timeout, WaitSignals { mask: None, held: None }) };
        if let (Some(budget), Ok(_) | Err(EINTR)) = (timeout, &result) {
            let left = budget.saturating_sub(started.elapsed());
            store(t, &timeval {
                tv_sec: left.as_secs().min(time_t::MAX as u64) as time_t,
                tv_usec: left.subsec_micros() as suseconds_t,
            })?;
        }
        result
    }) as i32
}

pub(crate) fn poll_events(bits: i32, requested: i16) -> i16 {
    let mut r = 0;
    if bits & EPOLLIN != 0 { r |= requested & (POLLIN | POLLRDNORM); }
    if bits & EPOLLOUT != 0 { r |= requested & (POLLOUT | POLLWRNORM); }
    if bits & EPOLLERR != 0 { r |= POLLERR; }
    if bits & EPOLLHUP != 0 { r |= POLLHUP; }
    if bits & EPOLLRDHUP != 0 { r |= requested & POLLRDHUP; }
    r
}

fn poll_count(n: nfds_t) -> Result<usize> {
    let mut limit: rlimit = unsafe { std::mem::zeroed() };
    raw(unsafe { syscall(SYS_getrlimit, RLIMIT_NOFILE, &mut limit) })?;
    if n > limit.rlim_cur { return Err(EINVAL); }
    let n = usize::try_from(n).map_err(|_| EINVAL)?;
    n.checked_mul(std::mem::size_of::<pollfd>()).filter(|&b| b <= isize::MAX as usize).ok_or(EINVAL)?;
    Ok(n)
}

unsafe fn large_poll_virtual(p: *const pollfd, n: nfds_t) -> Result<bool> {
    let n = poll_count(n)?;
    let mut chunk = [pollfd { fd: -1, events: 0, revents: 0 }; CHUNK];
    for offset in (0..n).step_by(chunk.len()) {
        let len = (n - offset).min(chunk.len());
        memory(chunk.as_mut_ptr().cast(), p.wrapping_add(offset).cast_mut().cast(), len * std::mem::size_of::<pollfd>(), false)?;
        for fd in &chunk[..len] {
            if owned(fd.fd)?.is_some() || tracked_epoll(fd.fd) { return Ok(true); }
        }
    }
    Ok(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_ppoll(p: *mut pollfd, n: nfds_t, t: *const timespec, mask: *const sigset_t) -> i32 {
    ffi(|| {
        if SOCKET_FDS.any() && unsafe { large_poll_virtual(p, n)? } {
            return unsafe { poll_virtual(p, n, load_duration(t)?, WaitSignals::new(mask)?) };
        }
        let mut timeout = load_timespec(t)?;
        let tp = timeout.as_mut().map_or(ptr::null_mut(), |ts| ts as *mut _);
        raw(unsafe { syscall(SYS_ppoll, p, n, tp, mask, SIGSET) })
    }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_pselect(n: i32, r: *mut fd_set, w: *mut fd_set, e: *mut fd_set, t: *const timespec, mask: *const sigset_t) -> i32 {
    ffi(|| {
        if select_maybe_virtual(n) && large_select_virtual(n, [r, w, e])? {
            return unsafe { select_virtual(n, [r, w, e], load_duration(t)?, WaitSignals::new(mask)?) };
        }
        #[repr(C)]
        struct Mask { ptr: *const sigset_t, len: usize }
        let mask = Mask { ptr: mask, len: SIGSET };
        let mut timeout = load_timespec(t)?;
        let tp = timeout.as_mut().map_or(ptr::null_mut(), |ts| ts as *mut _);
        raw(unsafe { syscall(SYS_pselect6, n, r, w, e, tp, &mask) })
    }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_pwait2(epfd: i32, p: *mut epoll_event, max: i32, t: *const timespec, mask: *const sigset_t) -> i32 {
    ffi(|| if let Some(epoll) = tracked_key(epfd)? {
        unsafe { epwait(epfd, epoll, p, max, load_duration(t)?, mask) }
    } else {
        raw(unsafe { syscall(SYS_epoll_pwait2, epfd, p, max, t, mask, SIGSET) })
    }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed___poll_chk(p: *mut pollfd, n: nfds_t, timeout: i32, size: usize) -> i32 {
    check_poll_size(n, size);
    unsafe { ntcp_managed_poll(p, n, timeout) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed___ppoll_chk(p: *mut pollfd, n: nfds_t, t: *const timespec, mask: *const sigset_t, size: usize) -> i32 {
    check_poll_size(n, size);
    unsafe { ntcp_managed_ppoll(p, n, t, mask) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(map: &Registry, epoll: u64) -> &Registration { &map.epolls[&epoll].regs[&(4, 42)] }
    fn is_epoll(fd: i32) -> Result<bool> { Ok(tracked_key(fd)?.is_some()) }
    fn fixtures<const N: usize>(entries: [(u64, u32); N]) -> Registry {
        let mut map = Registry::new();
        for (epoll, events) in entries {
            map.epolls.insert(epoll, Epoll { generation: 1, ..Epoll::default() });
            map.register(epoll, (4, 42), Registration { id: 42, generation: 1, armed: true, events, data: 4, seen: None, exclusive_grant: 0, exclusive_seen: [None; 5], queued: false }).unwrap();
        }
        map
    }

    #[test]
    fn exclusive_arbitration_classes_abi_close_and_poll_events() {
        for edge in [0, EPOLLET] {
            let m = (EPOLLIN | EPOLLEXCLUSIVE | edge) as u32;
            let mut map = fixtures([(1, m), (2, m), (3, (EPOLLIN | EPOLLET) as u32)]);
            let (first, second) = ([1, 0, 0, 0, 0], [2, 0, 0, 0, 0]);
            assert!(eligible_bits(reg(&map, 1), EPOLLIN as u32, first) != 0 && eligible_bits(reg(&map, 2), EPOLLIN as u32, first) != 0);
            claim_exclusive(&mut map, 1, (4, 42), first, EPOLLIN as u32);
            assert!(eligible_bits(reg(&map, 2), EPOLLIN as u32, first) == 0 && eligible_bits(reg(&map, 3), EPOLLIN as u32, first) != 0);
            assert_eq!(eligible_bits(reg(&map, 1), EPOLLIN as u32, first) != 0, edge == 0);
            claim_exclusive(&mut map, 2, (4, 42), second, EPOLLIN as u32);
            assert!(eligible_bits(reg(&map, 1), EPOLLIN as u32, second) == 0 && eligible_bits(reg(&map, 2), EPOLLIN as u32, first) == 0);
            map.remove(2);
            assert!(eligible_bits(reg(&map, 1), EPOLLIN as u32, second) != 0);
        }
        let m = (EPOLLIN | EPOLLOUT | EPOLLET | EPOLLEXCLUSIVE) as u32;
        let mut map = fixtures([(1, m), (2, m)]);
        let obs = [1, 1, 0, 0, 0];
        claim_exclusive(&mut map, 1, (4, 42), obs, EPOLLIN as u32);
        assert_eq!(eligible_bits(reg(&map, 2), (EPOLLIN | EPOLLOUT) as u32, obs), EPOLLOUT as u32);
        claim_exclusive(&mut map, 2, (4, 42), obs, EPOLLOUT as u32);
        assert_eq!(eligible_bits(reg(&map, 1), (EPOLLIN | EPOLLOUT) as u32, obs), 0);
        assert_eq!(eligible_bits(reg(&map, 2), (EPOLLIN | EPOLLOUT) as u32, [2, 1, 0, 0, 0]), EPOLLIN as u32);

        let (fd, t) = token(SOCK_CLOEXEC).unwrap();
        install(fd, t, 982).unwrap();
        PID.store(unsafe { syscall(SYS_getpid) as i32 }, Ordering::Release);
        let epfd = unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 };
        let mut ev = epoll_event { events: 0, u64: 7 };
        for extra in [EPOLLONESHOT, EPOLLRDHUP] {
            ev.events = (EPOLLIN | EPOLLEXCLUSIVE | extra) as u32;
            assert_eq!((unsafe { ntcp_managed_epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) }, errno()), (-1, EINVAL));
        }
        ev.events = (EPOLLIN | EPOLLEXCLUSIVE) as u32;
        assert_eq!(unsafe { ntcp_managed_epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) }, 0);
        ev.events = EPOLLIN as u32;
        assert_eq!((unsafe { ntcp_managed_epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &mut ev) }, errno()), (-1, EINVAL));
        assert_eq!(unsafe { ntcp_managed_epoll_ctl(epfd, EPOLL_CTL_DEL, fd, ptr::null_mut()) }, 0);
        close_epoll(epfd).unwrap();
        TOKENS.lock().unwrap().remove(&fd);
        unsafe { syscall(SYS_close, fd); syscall(SYS_close, epfd); }

        let efd = unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 };
        let _epolls = EPOLLS.lock().unwrap();
        assert_eq!(unsafe { crate::close(efd) }, 0);
        drop(_epolls);

        assert_eq!(poll_events(EPOLLIN | EPOLLOUT, POLLIN), POLLIN);
        assert_eq!(poll_events(EPOLLIN | EPOLLOUT, POLLOUT), POLLOUT);
        assert_eq!(poll_events(EPOLLIN | EPOLLOUT, POLLPRI), 0);
        assert_eq!(poll_events(EPOLLIN | EPOLLRDHUP, 0), 0);
        assert_eq!(poll_events(EPOLLIN | EPOLLRDHUP, POLLIN | POLLRDHUP), POLLIN | POLLRDHUP);
        assert_eq!(poll_events(EPOLLERR | EPOLLHUP, 0), POLLERR | POLLHUP);
    }

    #[test]
    fn epoll_ctl_untracked_ops_and_sub_ms_wait_rounding() {
        let (fd, t) = token(SOCK_CLOEXEC).unwrap();
        install(fd, t, 986).unwrap();
        PID.store(unsafe { syscall(SYS_getpid) as i32 }, Ordering::Release);
        let epfd = unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 };
        let mut ev = epoll_event { events: EPOLLIN as u32, u64: 1 };
        assert_eq!((unsafe { ntcp_managed_epoll_ctl(epfd, EPOLL_CTL_DEL, fd, ptr::null_mut()) }, errno()), (-1, ENOENT));
        assert!(!tracked_epoll(epfd) && !is_epoll(epfd).unwrap());
        assert_eq!((unsafe { ntcp_managed_epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &mut ev) }, errno()), (-1, ENOENT));
        assert!(!tracked_epoll(epfd) && !is_epoll(epfd).unwrap());
        assert_eq!((unsafe { ntcp_managed_epoll_ctl(epfd, 99, fd, &mut ev) }, errno()), (-1, EINVAL));
        assert!(!tracked_epoll(epfd) && !is_epoll(epfd).unwrap());
        TOKENS.lock().unwrap().remove(&fd);
        unsafe { syscall(SYS_close, fd); syscall(SYS_close, epfd); }

        let sub_ms = Instant::now() + Duration::from_micros(400);
        assert_eq!((wait_ms(Some(sub_ms)), wait_ms(None)), (1, -1));
        let ts = wait_slice_timespec(Some(sub_ms), false, Duration::from_millis(1));
        assert_eq!(ts.tv_sec, 0);
        assert!(ts.tv_nsec > 0 && ts.tv_nsec <= 400_000);
    }

    #[test]
    fn select_exceptfds_timeout_and_epoll_unprobed_reprobe() {
        if !crate::test_support::run_child(
            "readiness::tests::select_exceptfds_timeout_and_epoll_unprobed_reprobe",
            "NTCP_TEST_SELECT_EXCEPT_CHILD",
        ) {
            return;
        }
        assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
        let id = call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
        let (fd, t) = token(SOCK_CLOEXEC).unwrap();
        install(fd, t, id).unwrap();

        let (mut rfds, mut wfds, mut efds): (fd_set, fd_set, fd_set) = unsafe {
            (std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed())
        };
        unsafe { FD_SET(fd, &mut rfds); FD_SET(fd, &mut wfds); FD_SET(fd, &mut efds); }
        let mut tv = timeval { tv_sec: 0, tv_usec: 0 };
        assert_eq!(unsafe { ntcp_managed_select(fd + 1, &mut rfds, &mut wfds, &mut efds, &mut tv) }, 0);
        assert!(!unsafe { FD_ISSET(fd, &efds) });

        let mut pfd = pollfd { fd, events: POLLIN | POLLPRI, revents: 0 };
        assert_eq!(unsafe { ntcp_managed_poll(&mut pfd, 1, 0) }, 0);
        assert_eq!(pfd.revents, 0);

        let peer = crate::test_support::sockaddr_v4(std::net::Ipv4Addr::new(10, 73, 0, 9), 80);
        assert_eq!(
            (unsafe { ntcp_managed_connect(fd, (&peer as *const sockaddr_in).cast(), std::mem::size_of::<sockaddr_in>() as socklen_t) }, errno()),
            (-1, EINPROGRESS)
        );
        assert_eq!(unsafe { ntcp_managed_shutdown(fd, SHUT_RDWR) }, 0);

        unsafe { FD_ZERO(&mut rfds); FD_ZERO(&mut efds); FD_SET(fd, &mut rfds); FD_SET(fd, &mut efds); }
        let mut big_tv = timeval { tv_sec: 3_000_000, tv_usec: 500_000 };
        assert_eq!(unsafe { ntcp_managed_select(fd + 1, &mut rfds, ptr::null_mut(), &mut efds, &mut big_tv) }, 1);
        assert!(unsafe { FD_ISSET(fd, &rfds) } && !unsafe { FD_ISSET(fd, &efds) });
        assert!(big_tv.tv_sec >= 2_999_990 && big_tv.tv_sec <= 3_000_000);

        // Error (EBADF) must not clobber *timeout.
        let closed_fd = unsafe { syscall(SYS_eventfd2, 0, EFD_CLOEXEC) as i32 };
        assert!(closed_fd >= 0);
        unsafe { syscall(SYS_close, closed_fd); }
        unsafe { FD_ZERO(&mut rfds); FD_SET(fd, &mut rfds); FD_SET(closed_fd, &mut rfds); }
        let mut err_tv = timeval { tv_sec: 42, tv_usec: 123_456 };
        let nfds = fd.max(closed_fd) + 1;
        assert_eq!((unsafe { ntcp_managed_select(nfds, &mut rfds, ptr::null_mut(), ptr::null_mut(), &mut err_tv) }, errno()), (-1, EBADF));
        assert_eq!((err_tv.tv_sec, err_tv.tv_usec), (42, 123_456));

        // epoll_wait(..., 0) with stale changes (unprobed = true) must re-probe instead of returning 0.
        let epfd = unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 };
        let mut ev = epoll_event { events: (EPOLLIN | EPOLLHUP) as u32, u64: fd as u64 };
        assert_eq!(unsafe { ntcp_managed_epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) }, 0);
        {
            let mut map = EPOLLS.lock().unwrap();
            let epoll = map.tracked(epfd).unwrap().0;
            let ep = map.epolls.get_mut(&epoll).unwrap();
            ep.changes = u64::MAX;
            ep.ready.clear();
            ep.regs.get_mut(&(fd, id)).unwrap().queued = false;
        }
        let mut out = [epoll_event { events: 0, u64: 0 }; 4];
        assert_eq!(unsafe { ntcp_managed_epoll_wait(epfd, out.as_mut_ptr(), 4, 0) }, 1);
        let got = out[0].u64;
        assert_eq!(got, fd as u64);

        assert_eq!(unsafe { ntcp_managed_close(epfd) }, 0);
        assert_eq!(unsafe { ntcp_managed_close(fd) }, 0);
    }
}

boundary_entry!(poll, "ntcp_c_poll", (p: *mut pollfd, n: nfds_t, timeout: i32) -> i32);
boundary_entry!(ppoll, "ntcp_c_ppoll", (p: *mut pollfd, n: nfds_t, t: *const timespec, mask: *const sigset_t) -> i32);
boundary_entry!(select, "ntcp_c_select", (n: i32, r: *mut fd_set, w: *mut fd_set, e: *mut fd_set, t: *mut timeval) -> i32);
boundary_entry!(pselect, "ntcp_c_pselect", (n: i32, r: *mut fd_set, w: *mut fd_set, e: *mut fd_set, t: *const timespec, mask: *const sigset_t) -> i32);
boundary_entry!(epoll_wait, "ntcp_c_epoll_wait", (epfd: i32, p: *mut epoll_event, max: i32, timeout: i32) -> i32);
boundary_entry!(epoll_pwait, "ntcp_c_epoll_pwait", (epfd: i32, p: *mut epoll_event, max: i32, timeout: i32, mask: *const sigset_t) -> i32);
boundary_entry!(epoll_pwait2, "ntcp_c_epoll_pwait2", (epfd: i32, p: *mut epoll_event, max: i32, t: *const timespec, mask: *const sigset_t) -> i32);
boundary_entry!(__poll_chk, "ntcp_c___poll_chk", (p: *mut pollfd, n: nfds_t, timeout: i32, size: usize) -> i32);
boundary_entry!(__ppoll_chk, "ntcp_c___ppoll_chk", (p: *mut pollfd, n: nfds_t, t: *const timespec, mask: *const sigset_t, size: usize) -> i32);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_boundary_poll(p: *const pollfd, n: nfds_t) -> i32 {
    if !SOCKET_FDS.any() { 0 } else { ffi(|| Ok(unsafe { large_poll_virtual(p, n)? } as i64)) as i32 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_boundary_select(n: i32, r: *const fd_set, w: *const fd_set, e: *const fd_set) -> i32 {
    if !select_maybe_virtual(n) { 0 } else { ffi(|| Ok(large_select_virtual(n, [r, w, e])? as i64)) as i32 }
}

boundary_entry!(epoll_create, "ntcp_c_epoll_create", (size: i32) -> i32);
boundary_entry!(epoll_create1, "ntcp_c_epoll_create1", (flags: i32) -> i32);
boundary_entry!(epoll_ctl, "ntcp_c_epoll_ctl", (epfd: i32, op: i32, fd: i32, p: *mut epoll_event) -> i32);
