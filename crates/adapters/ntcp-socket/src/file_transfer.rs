// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

// Registered private aliases pin the logical socket; native dups pin the file description.
struct PinnedFd(i32, bool);
impl PinnedFd {
    fn new(fd: i32) -> Result<Self> {
        let (fd, registered) = duplicate_registered(fd, None, F_DUPFD_CLOEXEC, 0)?;
        Ok(Self(fd as i32, registered))
    }
}
impl Drop for PinnedFd {
    fn drop(&mut self) {
        if !self.1 {
            unsafe { syscall(SYS_close, self.0) };
            return;
        }
        let last = TOKENS.lock().ok().and_then(|mut tokens| {
            let _mutation = Mutation::enter();
            unsafe { syscall(SYS_close, self.0) };
            remove_alias(&mut tokens, self.0)
        });
        let _ = finish_close(last);
    }
}
struct Pipe([i32; 2]);
impl Pipe {
    fn new() -> Result<Self> {
        let mut fds = [-1; 2];
        raw(unsafe { syscall(SYS_pipe2, fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) })?;
        Ok(Self(fds))
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        for fd in self.0 {
            unsafe { syscall(SYS_close, fd) };
        }
    }
}
fn mode(fd: i32) -> Result<mode_t> {
    let mut st: stat = unsafe { std::mem::zeroed() };
    raw(unsafe { syscall(SYS_fstat, fd, &mut st) })?;
    Ok(st.st_mode & S_IFMT)
}
fn pipe_nonblock(fd: i32, write: bool, flags: u32) -> Result<bool> {
    let status = raw(unsafe { syscall(SYS_fcntl, fd, F_GETFL) })? as i32;
    if status & O_ACCMODE == if write { O_RDONLY } else { O_WRONLY } {
        return Err(EBADF);
    }
    Ok(flags & SPLICE_F_NONBLOCK != 0 || status & O_NONBLOCK != 0)
}
fn pipe_poll(fd: i32, events: i16, timeout: i32) -> Result<i16> {
    let mut p = pollfd { fd, events, revents: 0 };
    raw(unsafe { syscall(SYS_poll, &mut p, 1, timeout) })?;
    Ok(p.revents)
}
fn broken_pipe() -> Result<i64> {
    unsafe { syscall(SYS_tgkill, syscall(SYS_getpid), syscall(SYS_gettid), SIGPIPE) };
    Err(EPIPE)
}
fn pipe_wait(fd: i32, events: i16, deadline: &mut Deadline) -> Result<()> {
    // Native pipe availability is independent of socket timeout; reset budget after wake.
    pipe_poll(fd, events, -1)?;
    deadline.start = std::time::Instant::now();
    Ok(())
}
fn send_source(id: u64, source: i32, offset: Option<usize>, count: usize, flags: u32) -> Result<i64> {
    let pipe_nonblock = offset.is_none() && pipe_nonblock(source, false, flags)?;
    let dontwait = !blocking(id)?;
    let mut deadline = Deadline::socket(id, true, false)?;
    let pipe = Pipe::new()?;
    let msg_flags = if flags & SPLICE_F_MORE != 0 { MSG_MORE } else { 0 };
    loop {
        if offset.is_none() {
            let events = pipe_poll(source, POLLIN, 0)?;
            if events & POLLIN == 0 {
                if events & POLLHUP != 0 {
                    return Ok(0);
                }
                if pipe_nonblock {
                    return Err(EAGAIN);
                }
                pipe_wait(source, POLLIN, &mut deadline)?;
                continue;
            }
        }
        match call(id, Op::Transfer { source, staging: pipe.0, offset, count, flags: msg_flags }) {
            Ok(reply) if reply.value == -EAGAIN => {
                if pipe_nonblock || offset.is_some() {
                    return Err(EAGAIN);
                }
                pipe_wait(source, POLLIN, &mut deadline)?;
            }
            Err(EAGAIN) if !dontwait => wait_until(id, EPOLLOUT, &deadline)?,
            Err(EPIPE) => return broken_pipe(),
            other => return other.map(|reply| reply.value as i64),
        }
    }
}
fn receive_pipe(fd: i32, id: u64, output: i32, n: usize, flags: u32) -> Result<i64> {
    let pipe_nonblock = pipe_nonblock(output, true, flags)?;
    let dontwait = !blocking(id)?;
    let mut deadline = Deadline::socket(id, false, false)?;
    let input = TOKENS.lock().map_err(|_| EIO)?.get(&fd).ok_or(EBADF)?.input.clone();
    let _turn = lock_input(&input, id, 0, &deadline)?;
    loop {
        let events = pipe_poll(output, POLLOUT, 0)?;
        if events & POLLERR != 0 {
            return broken_pipe();
        }
        if events & POLLOUT == 0 {
            if pipe_nonblock {
                return Err(EAGAIN);
            }
            pipe_wait(output, POLLOUT, &mut deadline)?;
            continue;
        }
        let urgent = call(id, Op::UrgentRemaining)?.timeout_us;
        // splice stops before the urgent octet; ordinary reads remain unchanged.
        if n != 0 && urgent == 1 {
            return Ok(0);
        }
        let count = if urgent > 1 { n.min((urgent - 1) as usize) } else { n };
        match receive_once(id, output, count, flags) {
            Ok(Some(moved)) => return Ok(moved),
            Ok(None) if pipe_nonblock => return Err(EAGAIN),
            Ok(None) => pipe_wait(output, POLLOUT, &mut deadline)?,
            // Not until EPOLLIN: a record in the error queue would end that wait at once, and take turn after turn.
            Err(EAGAIN) if !dontwait => wait_readable(id, &deadline)?,
            Err(error) => return Err(error),
        }
    }
}
/// The most that is ever in the private pipe, and what a pipe has room for, unless the kernel gives it fewer pages.
/// The runtime takes it off the limit when it starts.
pub(crate) const STAGING_BYTES: usize = runtime::BYTES;
/// So there is never more than one filled private pipe: callers of `splice` out take turns, each for one attempt.
/// Nothing in it waits, neither for data nor for room in the program's pipe nor until the connection's output has
/// left: the runtime answers `Op::Stage` and `Op::Discard` at once. But `splice` takes the lock of the program's
/// pipe. A reader that copies to memory which has to be fetched first keeps that lock for as long, and then holds
/// up the other callers here, never the runtime.
pub(crate) static STAGING: Mutex<()> = Mutex::new(());
/// Moves unread octets to the program's pipe and takes from the stream what went. None if the pipe has no room.
fn receive_once(id: u64, output: i32, count: usize, flags: u32) -> Result<Option<i64>> {
    // A handler that doesn't return would keep the turn for ever. While the caller waits for its turn, signals wait
    // as they do for the lock of a pipe in the kernel. The six signals of faults still come through: a handler for one
    // that another thread sends and that jumps out of here keeps the turn. Held, a fault that the program handles, as
    // for pages of the heap that it protects or for the system calls of a sandbox, would end the process.
    let signals = readiness::HeldSignals::hold()?;
    let moved = {
        let _turn = STAGING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let pipe = Pipe::new()?;
        let staged = i64::from(call(id, Op::Stage(pipe.0[1], count))?.value);
        #[cfg(test)]
        staged::look(&pipe);
        if staged == 0 { return Ok(Some(0)); }
        let moved = raw(unsafe {
            syscall(
                SYS_splice,
                pipe.0[0], ptr::null_mut::<loff_t>(),
                output, ptr::null_mut::<loff_t>(),
                staged as usize, flags | SPLICE_F_NONBLOCK,
            )
        });
        // A child that another thread has forked meanwhile keeps the pipe, so what is left has to go before the turn.
        if moved != Ok(staged) { call(id, Op::Discard(pipe.0[0]))?; }
        moved
    };
    if moved == Err(EAGAIN) { return Ok(None); }
    let moved = moved?;
    // This may wait until the connection's output has left, so it comes after the turn.
    take_delivered(id, moved as usize, signals)?;
    Ok(Some(moved))
}
#[cfg(test)]
pub(crate) mod staged {
    use super::*;
    /// The private pipes, each kept open as a forked child would, and the most octets that were ever in them at once.
    #[derive(Default)]
    pub(crate) struct Seen { pipes: Vec<i32>, pub(crate) most: usize, pub(crate) capacity: usize }
    pub(crate) static SEEN: Mutex<Option<Seen>> = Mutex::new(None);
    /// Runs once, in the middle of the next attempt.
    pub(crate) static MEANWHILE: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);
    pub(super) fn look(pipe: &Pipe) {
        if let Some(seen) = &mut *SEEN.lock().unwrap() {
            let ask = |fd: i32, what: i32| raw(unsafe { syscall(SYS_fcntl, fd, what, 0) }).unwrap();
            seen.capacity = seen.capacity.max(ask(pipe.0[0], F_GETPIPE_SZ) as usize);
            seen.pipes.push(ask(pipe.0[0], F_DUPFD_CLOEXEC) as i32);
            let mut total = 0;
            seen.pipes.retain(|&fd| {
                let mut octets = 0i32;
                raw(unsafe { syscall(SYS_ioctl, fd, FIONREAD, &mut octets) }).unwrap();
                total += octets as usize;
                if octets == 0 { unsafe { syscall(SYS_close, fd) }; }
                octets != 0
            });
            seen.most = seen.most.max(total);
        }
        let meanwhile = MEANWHILE.lock().unwrap().take();
        // Otherwise gives another caller time to come in between.
        if let Some(run) = meanwhile { run(); } else { std::thread::sleep(std::time::Duration::from_micros(200)); }
    }
}
fn reject_splice_offsets(pipe_off: *mut loff_t, sock_off: *mut loff_t) -> Result<()> {
    if !pipe_off.is_null() {
        return Err(ESPIPE);
    }
    if !sock_off.is_null() {
        let _ = load(sock_off)?;
        return Err(EINVAL);
    }
    Ok(())
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_sendfile(
    out: i32, input: i32, offset: *mut off_t, n: usize,
) -> ssize_t {
    ffi(|| {
        if !offset.is_null() { let _ = load(offset)?; }
        if n > isize::MAX as usize { return Err(EINVAL); }
        let (output, input) = (PinnedFd::new(out)?, PinnedFd::new(input)?);
        match (owned(input.0)?, owned(output.0)?) {
            (None, Some(id)) => {
                if !matches!(mode(input.0)?, S_IFREG | S_IFBLK) { return Err(EINVAL); }
                send_source(id, input.0, Some(offset as usize), n, 0)
            }
            (None, None) => raw(unsafe { syscall(SYS_sendfile, output.0, input.0, offset, n) }),
            _ => Err(EINVAL),
        }
    }) as ssize_t
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntcp_managed_splice(
    input: i32, inoff: *mut loff_t, out: i32, outoff: *mut loff_t, n: usize, flags: u32,
) -> ssize_t {
    ffi(|| {
        let (input, output) = (PinnedFd::new(input)?, PinnedFd::new(out)?);
        let ids = (owned(input.0)?, owned(output.0)?);
        if ids == (None, None) {
            return raw(unsafe { syscall(SYS_splice, input.0, inoff, output.0, outoff, n, flags) });
        }
        if flags & !(SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT) != 0 {
            return Err(EINVAL);
        }
        match ids {
            (None, Some(id)) if mode(input.0)? == S_IFIFO => {
                reject_splice_offsets(inoff, outoff)?;
                pipe_nonblock(input.0, false, flags)?;
                if n == 0 { return Ok(0); }
                send_source(id, input.0, None, n, flags)
            }
            (Some(id), None) if mode(output.0)? == S_IFIFO => {
                reject_splice_offsets(outoff, inoff)?;
                pipe_nonblock(output.0, true, flags)?;
                if n == 0 { return Ok(0); }
                receive_pipe(input.0, id, output.0, n, flags)
            }
            _ => Err(EINVAL),
        }
    }) as ssize_t
}
boundary_entry!(sendfile, "ntcp_c_sendfile", (out: i32, input: i32, offset: *mut off_t, n: usize) -> ssize_t);
boundary_entry!(sendfile64, "ntcp_c_sendfile64", (out: i32, input: i32, offset: *mut off64_t, n: usize) -> ssize_t);
boundary_entry!(splice, "ntcp_c_splice", (input: i32, inoff: *mut loff_t, out: i32, outoff: *mut loff_t, n: usize, flags: u32) -> ssize_t);
