use crate::*;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

const EVENTS: usize = 4096;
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

struct Epoll {
    slot: usize,
    retained: i32,
    dev: dev_t,
    ino: ino_t,
    regs: BTreeMap<(i32, u64), Registration>,
    generation: u64,
    ready: VecDeque<((i32, u64), u64)>,
    changes: u64,
    native_first: bool,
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
    fn matches(&self, fd: i32) -> bool {
        let mut st: stat = unsafe { std::mem::zeroed() };
        unsafe { syscall(SYS_fstat, fd, &mut st) == 0 && st.st_dev == self.dev && st.st_ino == self.ino }
    }
}

impl Drop for Epoll {
    fn drop(&mut self) {
        EPOLL_FDS.release(self.slot);
        unsafe { syscall(SYS_close, self.retained); }
    }
}

struct Registry {
    epolls: BTreeMap<i32, Epoll>,
    watched: BTreeSet<(u64, i32, i32)>,
}

impl Registry {
    const fn new() -> Self {
        Self { epolls: BTreeMap::new(), watched: BTreeSet::new() }
    }
    fn span(id: u64) -> std::ops::RangeInclusive<(u64, i32, i32)> {
        (id, i32::MIN, i32::MIN)..=(id, i32::MAX, i32::MAX)
    }
    fn each_watcher(&mut self, id: u64, mut f: impl FnMut(i32, i32, &mut Registration)) {
        for &(_, epfd, fd) in self.watched.range(Self::span(id)) {
            let r = self.epolls.get_mut(&epfd).and_then(|ep| ep.regs.get_mut(&(fd, id))).expect("indexed epoll registration");
            f(epfd, fd, r);
        }
    }
    fn register(&mut self, epfd: i32, key: (i32, u64), r: Registration) -> Result<()> {
        let ep = self.epolls.get_mut(&epfd).expect("tracked epoll");
        if ep.regs.contains_key(&key) {
            return Err(EEXIST);
        }
        ep.regs.insert(key, r);
        self.watched.insert((key.1, epfd, key.0));
        Ok(())
    }
    fn queue(&mut self, epfd: i32, key: (i32, u64)) {
        if let Some(ep) = self.epolls.get_mut(&epfd)
            && let Some(r) = ep.regs.get_mut(&key)
            && !r.queued
        {
            r.queued = true;
            ep.ready.push_back((key, r.generation));
        }
    }
    fn unregister(&mut self, epfd: i32, key: (i32, u64)) -> Option<Registration> {
        let removed = self.epolls.get_mut(&epfd)?.regs.remove(&key)?;
        self.watched.remove(&(key.1, epfd, key.0));
        Some(removed)
    }
    fn remove(&mut self, epfd: i32) -> Option<Epoll> {
        let ep = self.epolls.remove(&epfd)?;
        for &(fd, id) in ep.regs.keys() {
            self.watched.remove(&(id, epfd, fd));
        }
        Some(ep)
    }
}

static EPOLL_FDS: FdTable = FdTable::new();
static EPOLLS: Mutex<Registry> = Mutex::new(Registry::new());

pub fn is_epoll(fd: i32) -> Result<bool> {
    if !inherited(&EPOLL_FDS, fd) {
        return Ok(false);
    }
    mutation_context()?;
    Ok(EPOLLS.lock().map_err(|_| EIO)?.epolls.contains_key(&fd))
}

pub fn tracked_epoll(fd: i32) -> bool {
    inherited(&EPOLL_FDS, fd)
}

pub fn close_epoll(fd: i32) -> Result<()> {
    if !inherited(&EPOLL_FDS, fd) {
        return Ok(());
    }
    is_epoll(fd)?;
    let mut map = EPOLLS.lock().map_err(|_| EIO)?;
    if let Some(ep) = map.remove(fd) {
        for r in ep.regs.values().filter(|r| r.exclusive_grant != 0) {
            release_exclusive(&mut map, r.id);
        }
    }
    Ok(())
}

#[cfg(feature = "packet-test")]
pub(crate) fn stop_packet_backend() {
    let mut epolls = EPOLLS.lock().unwrap_or_else(|e| e.into_inner());
    epolls.epolls.clear();
    epolls.watched.clear();
}

pub fn closed(id: u64) {
    if let Ok(mut map) = EPOLLS.lock() {
        let watchers: Vec<_> = map.watched.range(Registry::span(id)).copied().collect();
        for (_, epfd, fd) in watchers {
            map.unregister(epfd, (fd, id));
        }
    }
}

fn claim_exclusive(map: &mut Registry, epfd: i32, key: (i32, u64), observed: [u64; 5], ready: u32) {
    map.each_watcher(key.1, |other_epfd, fd, r| {
        if r.events & EPOLLEXCLUSIVE as u32 == 0 {
            return;
        }
        for (i, &bit) in socket_options::EDGE_BITS.iter().enumerate() {
            let bit = bit as u32;
            if ready & bit == 0 || r.exclusive_seen[i].is_some_and(|s| observed[i].wrapping_sub(s) >= (1 << 63)) {
                continue;
            }
            r.exclusive_seen[i] = Some(observed[i]);
            if (other_epfd, fd) == (epfd, key.0) {
                r.exclusive_grant |= bit;
            } else {
                r.exclusive_grant &= !bit;
            }
        }
    });
}

fn release_exclusive(map: &mut Registry, id: u64) {
    let mut reopened = Vec::new();
    map.each_watcher(id, |epfd, fd, r| {
        if r.events & EPOLLEXCLUSIVE as u32 != 0 {
            r.seen = None;
            r.exclusive_grant = 0;
            r.exclusive_seen = [None; 5];
            reopened.push((epfd, (fd, id)));
        }
    });
    for (epfd, key) in reopened {
        map.queue(epfd, key);
    }
}

fn deadline(timeout: i32) -> Option<Instant> {
    (timeout >= 0).then(|| Instant::now() + Duration::from_millis(timeout as u64))
}

fn wait_slice_ms(deadline: Option<Instant>, immediate: bool, timeout: i32, max_ms: i32) -> i32 {
    if immediate || timeout == 0 {
        0
    } else if let Some(d) = deadline {
        d.saturating_duration_since(Instant::now())
            .as_nanos()
            .div_ceil(1_000_000)
            .min(max_ms as u128) as i32
    } else {
        max_ms
    }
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

fn check_poll_size(n: nfds_t, size: usize) {
    if n > (size / std::mem::size_of::<pollfd>()) as nfds_t {
        unsafe { __chk_fail(); }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_create(size: i32) -> i32 {
    ffi(|| if size <= 0 { Err(EINVAL) } else { raw(unsafe { syscall(SYS_epoll_create, size) }) }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_create1(flags: i32) -> i32 {
    ffi(|| raw(unsafe { syscall(SYS_epoll_create1, flags) })) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_ctl(epfd: i32, op: i32, fd: i32, p: *mut epoll_event) -> i32 {
    const ALLOWED: u32 = (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP | EPOLLONESHOT | EPOLLET | EPOLLEXCLUSIVE) as u32;
    ffi(|| {
        let Some(id) = owned(fd)? else {
            return if is_epoll(fd)? { Err(EOPNOTSUPP) } else { raw(unsafe { syscall(SYS_epoll_ctl, epfd, op, fd, p) }) };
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
        if event.events & !ALLOWED != 0 {
            return Err(EOPNOTSUPP);
        }
        if event.events & EPOLLEXCLUSIVE as u32 != 0
            && (op != EPOLL_CTL_ADD || event.events & (EPOLLONESHOT | EPOLLRDHUP) as u32 != 0)
        {
            return Err(EINVAL);
        }
        // Lock order: TOKENS -> EPOLLS; never held across an owner RPC.
        let tokens = TOKENS.lock().map_err(|_| EIO)?;
        if !tokens.get(&fd).is_some_and(|t| t.id == id && t.matches(fd)) {
            return Err(EBADF);
        }
        let mut map = EPOLLS.lock().map_err(|_| EIO)?;
        if map.epolls.get(&epfd).is_some_and(|ep| !ep.matches(epfd)) {
            map.remove(epfd);
        }
        if let std::collections::btree_map::Entry::Vacant(vacant) = map.epolls.entry(epfd) {
            validate_epfd(epfd)?;
            match op {
                EPOLL_CTL_ADD => {}
                EPOLL_CTL_MOD | EPOLL_CTL_DEL => return Err(ENOENT),
                _ => return Err(EINVAL),
            }
            let retained = raw(unsafe { syscall(SYS_fcntl, epfd, F_DUPFD_CLOEXEC, 0) })? as i32;
            let slot = match reserve_fd(&EPOLL_FDS, epfd) {
                Ok(slot) => slot,
                Err(e) => {
                    unsafe { syscall(SYS_close, retained); }
                    return Err(e);
                }
            };
            let mut st: stat = unsafe { std::mem::zeroed() };
            if unsafe { syscall(SYS_fstat, epfd, &mut st) } < 0 {
                let e = errno();
                EPOLL_FDS.release(slot);
                unsafe { syscall(SYS_close, retained); }
                return Err(e);
            }
            vacant.insert(Epoll {
                slot,
                retained,
                dev: st.st_dev,
                ino: st.st_ino,
                regs: BTreeMap::new(),
                generation: 0,
                ready: VecDeque::new(),
                changes: 0,
                native_first: false,
            });
        }
        let ep = map.epolls.get_mut(&epfd).unwrap();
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
            EPOLL_CTL_ADD => { map.register(epfd, key, reg)?; map.queue(epfd, key); }
            EPOLL_CTL_MOD => {
                let r = ep.regs.get_mut(&key).ok_or(ENOENT)?;
                if r.events & EPOLLEXCLUSIVE as u32 != 0 { return Err(EINVAL); }
                *r = reg;
                map.queue(epfd, key);
            }
            EPOLL_CTL_DEL => {
                let removed = map.unregister(epfd, key).ok_or(ENOENT)?;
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

unsafe fn epwait(epfd: i32, p: *mut epoll_event, max: i32, timeout: i32, mask: *const sigset_t) -> Result<i64> {
    if !is_epoll(epfd)? {
        return raw(unsafe { syscall(SYS_epoll_pwait, epfd, p, max, timeout, mask, 8) });
    }
    if max <= 0 { return Err(EINVAL); }
    if p.is_null() { return Err(EFAULT); }
    if !mask.is_null() { return Err(EOPNOTSUPP); }
    let native_first = {
        let mut map = EPOLLS.lock().map_err(|_| EIO)?;
        let ep = map.epolls.get_mut(&epfd).ok_or(EBADF)?;
        ep.native_first = !ep.native_first;
        ep.native_first
    };
    let deadline = deadline(timeout);
    let cap = (max as usize).min(EVENTS);
    let mut reprobes = 0u8;
    loop {
        let (since, probe) = {
            let mut map = EPOLLS.lock().map_err(|_| EIO)?;
            let ep = map.epolls.get_mut(&epfd).ok_or(EBADF)?;
            ep.compact();
            let mut ids: Vec<u64> = ep.ready.iter().filter_map(|&(k, g)| ep.queued(k, g).map(|r| r.id)).collect();
            ids.sort_unstable();
            ids.dedup();
            (ep.changes, ids)
        };
        let native_count = if native_first {
            raw(unsafe { syscall(SYS_epoll_pwait, epfd, p, cap as i32, 0, mask, 8) })? as usize
        } else {
            0
        };
        if native_count == cap {
            return Ok(native_count as i64);
        }
        let reply = match ready_changes_call(since, probe) {
            Ok(r) => r,
            Err(_) if native_count != 0 => return Ok(native_count as i64),
            Err(e) => return Err(e),
        };
        let states: HashMap<u64, (i32, [u64; 5])> = reply.ready.iter().map(|&(id, bits, obs)| (id, (bits, obs))).collect();
        let available = cap - native_count;
        let tokens = TOKENS.lock().map_err(|_| EIO)?;
        let mut map = EPOLLS.lock().map_err(|_| EIO)?;
        if !map.epolls.contains_key(&epfd) {
            return Err(EBADF);
        }
        let woken: Vec<(i32, u64)> = if reply.value != 0 {
            map.epolls[&epfd].regs.keys().copied().collect()
        } else {
            reply.ready.iter()
                .flat_map(|&(id, ..)| map.watched.range(Registry::span(id)))
                .filter(|&&(_, w, _)| w == epfd)
                .map(|&(id, _, fd)| (fd, id))
                .collect()
        };
        for key in woken { map.queue(epfd, key); }
        let ep = map.epolls.get_mut(&epfd).unwrap();
        ep.changes = reply.timeout_us;
        enum Action { Stale, Drop, Keep, Deliver([u64; 5], u32) }
        let entries: Vec<_> = ep.ready.drain(..).collect();
        let (mut plan, mut output, mut unprobed) = (Vec::with_capacity(entries.len()), Vec::new(), false);
        for &(key, generation) in &entries {
            let Some(r) = ep.queued(key, generation) else { plan.push(Action::Stale); continue; };
            if !r.armed || !tokens.of(r.id).any(|(fd, t)| t.matches(fd)) { plan.push(Action::Drop); continue; }
            let Some(&(bits, observed)) = states.get(&r.id) else { unprobed = true; plan.push(Action::Keep); continue; };
            if bits < 0 { plan.push(Action::Drop); continue; }
            let value = bits as u32 | if tokens.buffered(r.id) != 0 { EPOLLIN as u32 } else { 0 };
            let ready = value & (r.events | EPOLLERR as u32 | EPOLLHUP as u32);
            let claim = eligible_bits(r, ready, observed);
            if claim == 0 {
                plan.push(Action::Drop);
            } else if output.len() == available {
                plan.push(Action::Keep);
            } else {
                output.push(epoll_event { events: ready, u64: r.data });
                plan.push(Action::Deliver(observed, claim));
            }
        }
        if let Err(e) = store_array(p.wrapping_add(native_count), &output) {
            map.epolls.get_mut(&epfd).unwrap().ready.extend(entries);
            return if native_count != 0 { Ok(native_count as i64) } else { Err(e) };
        }
        for (&(key, generation), action) in entries.iter().zip(plan) {
            match action {
                Action::Stale => (),
                Action::Drop => map.epolls.get_mut(&epfd).unwrap().regs.get_mut(&key).unwrap().queued = false,
                Action::Keep => map.epolls.get_mut(&epfd).unwrap().ready.push_back((key, generation)),
                Action::Deliver(observed, claim) => {
                    if map.epolls[&epfd].regs[&key].events & EPOLLEXCLUSIVE as u32 != 0 {
                        claim_exclusive(&mut map, epfd, key, observed, claim);
                    }
                    let ep = map.epolls.get_mut(&epfd).unwrap();
                    let r = ep.regs.get_mut(&key).unwrap();
                    r.seen = Some(observed);
                    if r.events & EPOLLONESHOT as u32 != 0 { r.armed = false; }
                    if r.armed && r.events & EPOLLET as u32 == 0 {
                        ep.ready.push_back((key, generation));
                    } else {
                        r.queued = false;
                    }
                }
            }
        }
        drop(map);
        drop(tokens);
        let delivered = native_count + output.len();
        let wait = wait_slice_ms(deadline, delivered != 0 || unprobed, timeout, 10);
        let native_cap = cap - delivered;
        let n = if native_cap == 0 || native_count != 0 {
            0
        } else {
            match raw(unsafe { syscall(SYS_epoll_pwait, epfd, p.wrapping_add(delivered), native_cap as i32, wait, mask, 8) }) {
                Ok(n) => n as usize,
                Err(_) if delivered != 0 => return Ok(delivered as i64),
                Err(e) => return Err(e),
            }
        };
        if delivered + n != 0 { return Ok((delivered + n) as i64); }
        if timeout == 0 || deadline.is_some_and(|d| Instant::now() >= d) {
            if !unprobed || reprobes >= 2 { return Ok(0); }
            reprobes += 1;
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_wait(epfd: i32, p: *mut epoll_event, max: i32, timeout: i32) -> i32 {
    ffi(|| unsafe { epwait(epfd, p, max, timeout, ptr::null()) }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_pwait(epfd: i32, p: *mut epoll_event, max: i32, timeout: i32, mask: *const sigset_t) -> i32 {
    ffi(|| unsafe { epwait(epfd, p, max, timeout, mask) }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_poll(p: *mut pollfd, n: nfds_t, timeout: i32) -> i32 {
    ffi(|| unsafe { poll_impl(p, n, timeout, ptr::null()) }) as i32
}

unsafe fn poll_impl(p: *mut pollfd, n: nfds_t, timeout: i32, mask: *const sigset_t) -> Result<i64> {
    if !SOCKET_FDS.any() || !unsafe { large_poll_virtual(p, n)? } {
        return raw(unsafe { syscall(SYS_poll, p, n, timeout) });
    }
    let dur = (timeout >= 0).then(|| Duration::from_millis(timeout as u64));
    unsafe { poll_virtual(p, n, dur, mask, Some(timeout)) }
}

unsafe fn poll_virtual(
    p: *mut pollfd,
    n: nfds_t,
    timeout: Option<Duration>,
    mask: *const sigset_t,
    raw_timeout_ms: Option<i32>,
) -> Result<i64> {
    const ALLOWED_POLL: i16 = POLLIN | POLLOUT | POLLPRI | POLLRDNORM | POLLWRNORM | POLLRDHUP | POLLERR | POLLHUP | POLLNVAL;
    let count = poll_count(n)?;
    let mut original = load_array(p, count, count)?;
    let mut owned_fds = Vec::new();
    for (i, fd) in original.iter().enumerate() {
        if let Some(id) = owned(fd.fd)? { owned_fds.push((i, id)); }
    }
    if owned_fds.is_empty() {
        if let Some(ms) = raw_timeout_ms {
            return raw(unsafe { syscall(SYS_poll, p, n, ms) });
        }
        let ts = timeout.map(|d| timespec {
            tv_sec: d.as_secs().min(time_t::MAX as u64) as time_t,
            tv_nsec: d.subsec_nanos() as i64,
        });
        let tp = ts.as_ref().map_or(ptr::null(), |t| t as *const _);
        return raw(unsafe { syscall(SYS_ppoll, p, n, tp, mask, 8) });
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
            if req & !ALLOWED_POLL != 0 {
                return Err(if io_limit() < runtime::BYTES { runtime::unsupported_option("poll event mask") } else { EOPNOTSUPP });
            }
            let rev = if owned(original[i].fd)? != Some(id) { POLLNVAL } else { poll_events(call(id, Op::Ready)?.value, req) };
            original[i].revents = rev;
            virtual_ready |= rev != 0;
        }
        let ts = wait_slice_timespec(deadline, virtual_ready || immediate_zero, Duration::from_millis(1));
        raw(unsafe { syscall(SYS_ppoll, native.as_mut_ptr(), n, &ts, mask, 8) })?;
        for (o, nv) in original.iter_mut().zip(&native) { o.revents |= nv.revents; }
        let ready = original.iter().filter(|p| p.revents != 0).count();
        if ready != 0 || immediate_zero || deadline.is_some_and(|d| Instant::now() >= d) {
            store_array(p, &original)?;
            return Ok(ready as i64);
        }
    }
}

fn select_maybe_virtual(n: i32) -> bool {
    SOCKET_FDS.find_below(n, Some).is_some()
}

fn large_select_virtual(n: i32, sets: [*const fd_set; 3]) -> Result<bool> {
    let selected = |fd: i32| -> Result<bool> {
        for set in sets {
            if !set.is_null()
                && load(set.cast::<u64>().wrapping_add(fd as usize / 64))? & (1u64 << (fd % 64)) != 0
                && owned(fd)?.is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    };
    SOCKET_FDS
        .find_below(n, |fd| selected(fd).map(|hit| hit.then_some(())).transpose())
        .transpose()
        .map(|hit| hit.is_some())
}

fn copy_set(p: *mut fd_set, set: &mut fd_set, n: i32, to_user: bool) -> Result<()> {
    if !p.is_null() {
        memory((set as *mut fd_set).cast(), p.cast(), (n as usize).div_ceil(64) * 8, to_user)?;
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_select(n: i32, r: *mut fd_set, w: *mut fd_set, e: *mut fd_set, t: *mut timeval) -> i32 {
    ffi(|| {
        if !select_maybe_virtual(n) || !large_select_virtual(n, [r, w, e])? {
            return raw(unsafe { syscall(SYS_select, n, r, w, e, t) });
        }
        if n > FD_SETSIZE as i32 { return Err(EINVAL); }
        let ptrs = [r, w, e];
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
        let mut has_virtual = false;
        for p in &polls { has_virtual |= owned(p.fd)?.is_some(); }
        if !has_virtual { return raw(unsafe { syscall(SYS_select, n, r, w, e, t) }); }
        let timeout = if t.is_null() {
            None
        } else {
            let tv = load(t)?;
            if tv.tv_sec < 0 || tv.tv_usec < 0 || tv.tv_usec >= 1_000_000 { return Err(EINVAL); }
            Some(Duration::new(tv.tv_sec as u64, tv.tv_usec as u32 * 1000))
        };
        let started = Instant::now();
        let result = unsafe { poll_virtual(polls.as_mut_ptr(), polls.len() as nfds_t, timeout, ptr::null(), None) };
        let write_timeout = |budget: Duration| -> Result<()> {
            let left = budget.saturating_sub(started.elapsed());
            store(t, &timeval {
                tv_sec: left.as_secs().min(time_t::MAX as u64) as time_t,
                tv_usec: left.subsec_micros() as suseconds_t,
            })
        };
        match result {
            Ok(_) => {
                if polls.iter().any(|p| p.revents & POLLNVAL != 0) { return Err(EBADF); }
                if let Some(budget) = timeout { write_timeout(budget)?; }
            }
            Err(EINTR) => {
                if let Some(budget) = timeout { write_timeout(budget)?; }
                return Err(EINTR);
            }
            Err(e) => return Err(e),
        }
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
            if owned(fd.fd)?.is_some() { return Ok(true); }
        }
    }
    Ok(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_ppoll(p: *mut pollfd, n: nfds_t, t: *const timespec, mask: *const sigset_t) -> i32 {
    ffi(|| {
        if SOCKET_FDS.any() && unsafe { large_poll_virtual(p, n)? } { return Err(EOPNOTSUPP); }
        let mut timeout = load_timespec(t)?;
        let tp = timeout.as_mut().map_or(ptr::null_mut(), |ts| ts as *mut _);
        raw(unsafe { syscall(SYS_ppoll, p, n, tp, mask, 8) })
    }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_pselect(n: i32, r: *mut fd_set, w: *mut fd_set, e: *mut fd_set, t: *const timespec, mask: *const sigset_t) -> i32 {
    ffi(|| {
        if select_maybe_virtual(n) && large_select_virtual(n, [r, w, e])? { return Err(EOPNOTSUPP); }
        #[repr(C)]
        struct Mask { ptr: *const sigset_t, len: usize }
        let mask = Mask { ptr: mask, len: 8 };
        let mut timeout = load_timespec(t)?;
        let tp = timeout.as_mut().map_or(ptr::null_mut(), |ts| ts as *mut _);
        raw(unsafe { syscall(SYS_pselect6, n, r, w, e, tp, &mask) })
    }) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_epoll_pwait2(epfd: i32, p: *mut epoll_event, max: i32, t: *const timespec, mask: *const sigset_t) -> i32 {
    ffi(|| if is_epoll(epfd)? { Err(EOPNOTSUPP) } else { raw(unsafe { syscall(SYS_epoll_pwait2, epfd, p, max, t, mask, 8) }) }) as i32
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
    use std::mem::ManuallyDrop;

    fn reg(map: &Registry, epfd: i32) -> &Registration { &map.epolls[&epfd].regs[&(4, 42)] }
    fn fixtures<const N: usize>(entries: [(i32, u32); N]) -> ManuallyDrop<Registry> {
        let mut map = ManuallyDrop::new(Registry::new());
        for (epfd, events) in entries {
            map.epolls.insert(epfd, Epoll { slot: 0, retained: -1, dev: 0, ino: 0, generation: 1, ready: VecDeque::new(), changes: 0, native_first: false, regs: BTreeMap::new() });
            map.register(epfd, (4, 42), Registration { id: 42, generation: 1, armed: true, events, data: 4, seen: None, exclusive_grant: 0, exclusive_seen: [None; 5], queued: false }).unwrap();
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
            std::mem::forget(map.remove(2));
            release_exclusive(&mut map, 42);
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
        assert_eq!(wait_slice_ms(Some(sub_ms), false, 10, 10), 1);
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
            let ep = map.epolls.get_mut(&epfd).unwrap();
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
