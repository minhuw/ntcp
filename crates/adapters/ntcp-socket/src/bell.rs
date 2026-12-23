// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! How a thread that sleeps in the kernel on an epoll hears of our sockets.
//!
//! An epoll that holds sockets of ours also holds an eventfd, its bell. The runtime rings it
//! when a registered socket has news that the registration waits for. So the sleeper wakes at
//! once, also if it went to sleep before the first socket joined, and whoever polls the epoll
//! itself, or another epoll that contains it, sees it readable.
//!
//! The bell only says that a look is worth while. A thread that looks notes the count of rings
//! first, then asks the runtime for the state of the sockets, and then calls `leave`, which
//! keeps the bell up if events are left or if it has rung since the look began. The runtime
//! logs a change before it rings for it, so a look misses no news without a later ring.
//!
//! The bell is edge-triggered, so that a ring wakes one of several threads, as an event of a
//! socket does. A thread that leaves events for others makes a new edge. If the epoll is itself
//! in another one, which may hold it edge-triggered, every ring makes one, as news on Linux does.
use crate::*;
use std::sync::atomic::AtomicBool;

pub(crate) struct Bell {
    fd: i32,
    state: Mutex<State>,
}
#[derive(Default)]
struct State {
    /// The eventfd is readable.
    up: bool,
    /// Another epoll contains ours.
    nested: bool,
    rings: u64,
}

/// The epoll data of every bell: the address of an object of ours, so no program uses it.
fn data() -> u64 { &raw const WATCHES as u64 }

impl Bell {
    pub(crate) fn hang(epfd: i32) -> Result<Arc<Self>> {
        let fd = raw(unsafe { syscall(SYS_eventfd2, 0, EFD_NONBLOCK | EFD_CLOEXEC) })? as i32;
        let bell = Arc::new(Self { fd, state: Mutex::default() });
        let event = epoll_event { events: (EPOLLIN | EPOLLET) as u32, u64: data() };
        raw(unsafe { syscall(SYS_epoll_ctl, epfd, EPOLL_CTL_ADD, fd, &event) })?;
        Ok(bell)
    }
    fn state(&self) -> std::sync::MutexGuard<'_, State> { self.state.lock().expect("no panic under this lock") }
    fn lower(&self, state: &mut State) {
        let mut count = 0u64;
        if std::mem::take(&mut state.up) { unsafe { syscall(SYS_read, self.fd, &mut count, 8); } }
    }

    pub(crate) fn rings(&self) -> u64 { self.state().rings }
    pub(crate) fn ring(&self) {
        let mut state = self.state();
        state.rings += 1;
        if !std::mem::replace(&mut state.up, true) || state.nested { runtime::signal(self.fd); }
    }
    pub(crate) fn nest(&self) { self.state().nested = true; }
    /// Ends a look that began at `rings`. `waiting`: it leaves events. `heard`: the kernel has
    /// given the bell's event to this thread, so the others need a new one.
    pub(crate) fn leave(&self, waiting: bool, heard: bool, rings: u64) {
        let mut state = self.state();
        if !waiting && state.rings == rings { return self.lower(&mut state); }
        if !std::mem::replace(&mut state.up, true) || heard { runtime::signal(self.fd); }
    }
    pub(crate) fn silence(&self) { self.lower(&mut self.state()); }
}
impl Drop for Bell {
    fn drop(&mut self) { unsafe { syscall(SYS_close, self.fd); } }
}

/// Takes the bell's event out of the `n` that the kernel has just written to `p`. Returns how
/// many are left, and whether it was there.
pub(crate) unsafe fn take(p: *mut epoll_event, n: usize) -> (usize, bool) {
    let Some(at) = (0..n).find(|&i| unsafe { p.add(i).read_unaligned() }.u64 == data()) else { return (n, false) };
    for i in at + 1..n { unsafe { p.add(i - 1).write_unaligned(p.add(i).read_unaligned()) }; }
    (n - 1, true)
}

/// A registration: the socket, the epoll and the descriptor.
pub(crate) type Place = (u64, u64, i32);
struct Watch {
    awaited: u32,
    bell: Arc<Bell>,
}
struct Watches {
    places: BTreeMap<Place, Watch>,
    /// Armed since the last pass of the runtime, which knows whether the socket is ready.
    fresh: Vec<Place>,
}
/// All armed registrations, for the runtime. The lock is a leaf but for those of the bells,
/// and it is held for a few map operations and rings only.
static WATCHES: Mutex<Watches> = Mutex::new(Watches { places: BTreeMap::new(), fresh: Vec::new() });
static WATCHING: AtomicBool = AtomicBool::new(false);
static FRESH: AtomicBool = AtomicBool::new(false);

fn watches() -> std::sync::MutexGuard<'static, Watches> { WATCHES.lock().expect("no panic under this lock") }

pub(crate) fn watch(place: Place, awaited: u32, bell: &Arc<Bell>) {
    let mut watches = watches();
    watches.places.insert(place, Watch { awaited, bell: bell.clone() });
    watches.fresh.push(place);
    WATCHING.store(true, Ordering::Release);
    FRESH.store(true, Ordering::Release);
}
/// The registration has gone, or it waits for nothing until it is armed again.
pub(crate) fn unwatch(place: Place) {
    let mut watches = watches();
    watches.places.remove(&place);
    WATCHING.store(!watches.places.is_empty(), Ordering::Release);
}
/// Looks at an armed registration as if it were new.
pub(crate) fn renew(place: Place) {
    let mut watches = watches();
    if watches.places.contains_key(&place) {
        watches.fresh.push(place);
        FRESH.store(true, Ordering::Release);
    }
}

pub(crate) fn watching() -> bool { WATCHING.load(Ordering::Acquire) }
pub(crate) fn has_fresh() -> bool { FRESH.load(Ordering::Acquire) }
/// Rings for the logged changes, each with the readiness it brought, and for fresh
/// registrations of sockets that are ready now.
pub(crate) fn announce(changes: impl Iterator<Item = (u64, i32)>, readiness: impl Fn(u64) -> i32) {
    let mut watches = watches();
    FRESH.store(false, Ordering::Release);
    for place in std::mem::take(&mut watches.fresh) {
        if let Some(watch) = watches.places.get(&place) && readiness(place.0) as u32 & watch.awaited != 0 { watch.bell.ring(); }
    }
    for (id, bits) in changes {
        for (_, watch) in watches.places.range((id, 0, i32::MIN)..=(id, u64::MAX, i32::MAX)) {
            if bits as u32 & watch.awaited != 0 { watch.bell.ring(); }
        }
    }
}
pub(crate) fn ring_all() {
    for watch in watches().places.values() { watch.bell.ring(); }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readable(epfd: i32) -> bool {
        let mut p = pollfd { fd: epfd, events: POLLIN, revents: 0 };
        unsafe { syscall(SYS_poll, &mut p, 1, 0) == 1 }
    }
    fn wait(epfd: i32) -> (usize, bool) {
        let mut out = [epoll_event { events: 0, u64: 0 }; 4];
        let n = unsafe { syscall(SYS_epoll_pwait, epfd, out.as_mut_ptr(), 4, 0, ptr::null::<u64>(), 8usize) };
        unsafe { take(out.as_mut_ptr(), n as usize) }
    }

    #[test]
    fn a_bell_is_up_while_events_or_news_are_left() {
        let epfd = unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 };
        let bell = Bell::hang(epfd).unwrap();
        assert!(!readable(epfd) && wait(epfd) == (0, false));
        let rings = bell.rings();
        bell.ring();
        bell.ring();
        assert!(readable(epfd) && wait(epfd) == (0, true));
        // The event is taken: nobody else gets one, until events are left for them.
        assert!(!readable(epfd));
        bell.leave(true, true, bell.rings());
        assert!(readable(epfd) && readable(epfd));
        bell.leave(true, false, bell.rings());
        bell.leave(false, false, bell.rings());
        assert!(!readable(epfd) && wait(epfd) == (0, false));
        // A ring during the look counts, though the bell was up already.
        bell.ring();
        bell.leave(false, false, rings);
        assert!(readable(epfd));
        assert!(wait(epfd) == (0, true));
        bell.leave(false, true, rings);
        assert!(readable(epfd));
        bell.silence();
        assert!(!readable(epfd));
        unsafe { syscall(SYS_close, epfd); }
    }

    #[test]
    fn the_event_of_the_bell_never_reaches_the_program() {
        let event = |u64| epoll_event { events: 1, u64 };
        for at in 0..4 {
            let mut out: Vec<_> = (0..3).map(event).collect();
            out.insert(at, event(data()));
            assert_eq!(unsafe { take(out.as_mut_ptr(), 4) }, (3, true));
            assert_eq!(out[..3].iter().map(|e| e.u64).collect::<Vec<_>>(), [0, 1, 2]);
            assert_eq!(unsafe { take(out.as_mut_ptr(), 3) }, (3, false));
        }
    }

    #[test]
    fn rings_only_for_what_a_registration_awaits() {
        let epfd = unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 };
        let bell = Bell::hang(epfd).unwrap();
        let (place, out) = ((u64::MAX - 7, 1, 4), EPOLLOUT);
        let quiet = |f: &dyn Fn()| { let before = bell.rings(); f(); bell.rings() == before };
        let none = || std::iter::empty::<(u64, i32)>();
        watch(place, EPOLLIN as u32, &bell);
        assert!(watching() && has_fresh());
        assert!(quiet(&|| announce(none(), |_| out)) && !has_fresh());
        assert!(quiet(&|| announce([(place.0, out), (place.0 - 1, EPOLLIN)].into_iter(), |_| EPOLLIN)));
        assert!(!quiet(&|| announce([(place.0, out | EPOLLIN)].into_iter(), |_| 0)));
        renew(place);
        assert!(!quiet(&|| announce(none(), |_| EPOLLIN)));
        assert!(!quiet(&ring_all));
        renew(place);
        unwatch(place);
        assert!(quiet(&|| announce([(place.0, EPOLLIN)].into_iter(), |_| EPOLLIN)));
        unsafe { syscall(SYS_close, epfd); }
    }
}
