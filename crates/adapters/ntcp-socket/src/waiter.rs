// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! How a call sleeps until the runtime answers its request, and how a signal ends it.
//!
//! signal(7): a handler ends a blocked socket call with EINTR. If it was installed with
//! SA_RESTART the call goes on, but not if the socket has a timeout. A send that has already
//! transferred something returns how much instead, in all these cases.
//!
//! The caller sleeps in FUTEX_WAIT, for which the kernel follows the same rule: without a
//! timeout it starts the wait again after a handler with SA_RESTART, with one it never does.
//! For a send, the runtime changes the word from WAITING to PARTIAL with the first octet that
//! it transfers, and wakes nobody. A wait that the kernel starts again then finds another
//! value and returns, which tells of the handler. It looks the same if the word changed just
//! before the caller fell asleep; but then the thread has not given up its processor since.
//!
//! Withdrawal: only the runtime ends a request, so there is one answer to each, and no signal
//! can come between data and its delivery. The interrupted caller sends `Op::Withdraw` and
//! waits for the answer to its request, no longer than the loop takes for a pass.
//! - The runtime has answered before: the withdrawal finds nothing, and the caller returns
//!   the answer, be it data, a connection or an error. The signal came too late to matter.
//! - The request still waits: the runtime takes it out and answers it with the octets that a
//!   send has transferred, or with EINTR. A connect goes on without its caller.
//!
//! The runtime reads and writes the caller's buffers only for a request it has. So nobody
//! touches them any more when the call returns.
//!
//! A handler that runs before the caller sleeps counts as one that ran before the call. That
//! also holds between the two sleeps of a reader that first waits behind another reader.
use crate::*;
use std::sync::atomic::AtomicU32;

const WAITING: u32 = 0;
const PARTIAL: u32 = 1;
const ANSWERED: u32 = 2;

#[derive(Default)]
pub(crate) struct Waiter(AtomicU32);

/// The runtime's end. It wakes the caller when the request goes, with or without an answer.
pub(crate) struct Answer(Arc<Waiter>);
impl Drop for Answer {
    fn drop(&mut self) {
        let word = &self.0.0;
        word.store(ANSWERED, Ordering::Release);
        unsafe { syscall(SYS_futex, word.as_ptr(), FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1) };
    }
}
impl Answer {
    pub(crate) fn is_for(&self, waiter: &Arc<Waiter>) -> bool { Arc::ptr_eq(&self.0, waiter) }
    /// The request, a send, has transferred something and still waits.
    pub(crate) fn partial(&self) { self.0.0.store(PARTIAL, Ordering::Release); }
}

/// How often this thread has given up its processor to wait for something.
fn sleeps() -> c_long {
    let mut usage: rusage = unsafe { std::mem::zeroed() };
    unsafe { syscall(SYS_getrusage, RUSAGE_THREAD, &mut usage) };
    usage.ru_nvcsw
}

impl Waiter {
    pub(crate) fn answer(self: &Arc<Self>) -> Answer { Answer(self.clone()) }
    /// Sleeps until the request is answered: true. False if a signal ends the call before.
    pub(crate) fn sleep(&self, timeout: bool, send: bool) -> bool {
        static HOUR: timespec = timespec { tv_sec: 3600, tv_nsec: 0 };
        loop {
            let word = self.0.load(Ordering::Acquire);
            if word == ANSWERED { return true; }
            // The runtime minds the timeout of the socket. This one only selects the rule.
            let restarts = word == WAITING && !timeout;
            let before = if send && restarts { sleeps() } else { 0 };
            let limit = if restarts { ptr::null() } else { &raw const HOUR };
            let slept = raw(unsafe { syscall(SYS_futex, self.0.as_ptr(), FUTEX_WAIT | FUTEX_PRIVATE_FLAG, word, limit) });
            let restarted = send && restarts && slept == Err(EAGAIN) && self.0.load(Ordering::Acquire) == PARTIAL && sleeps() != before;
            if slept == Err(EINTR) || restarted { return false; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    static HANDLED: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn count(_: i32) { HANDLED.fetch_add(1, Ordering::SeqCst); }

    /// What `sleep` returns if the runtime has done `first`, then a handler runs, and then the
    /// answer comes.
    fn slept(flags: i32, timeout: bool, first: Option<Duration>) -> bool {
        let mut action: sigaction = unsafe { std::mem::zeroed() };
        (action.sa_sigaction, action.sa_flags) = (count as extern "C" fn(i32) as usize, flags);
        assert_eq!(unsafe { libc::sigaction(SIGUSR1, &action, ptr::null_mut()) }, 0);
        let waiter = Arc::new(Waiter::default());
        let (answer, target) = (waiter.answer(), unsafe { pthread_self() });
        let runtime = std::thread::spawn(move || {
            let nap = Duration::from_millis(30);
            if let Some(delay) = first { std::thread::sleep(delay); answer.partial(); }
            std::thread::sleep(nap);
            let before = HANDLED.load(Ordering::SeqCst);
            assert_eq!(unsafe { pthread_kill(target, SIGUSR1) }, 0);
            while HANDLED.load(Ordering::SeqCst) == before { std::thread::yield_now(); }
            std::thread::sleep(nap);
            drop(answer);
        });
        let answered = waiter.sleep(timeout, first.is_some());
        runtime.join().unwrap();
        answered
    }

    #[test]
    fn a_handler_ends_the_sleep_as_signal_7_says() {
        let later = Some(Duration::from_millis(30));
        for round in 0..3 {
            assert!(!slept(0, false, None) && slept(SA_RESTART, false, None), "{round}");
            assert!(!slept(0, true, None) && !slept(SA_RESTART, true, None), "{round}");
            // Octets are out, since before the sleep or since a moment in it.
            for first in [Some(Duration::ZERO), later] {
                for (flags, timeout) in [(0, false), (SA_RESTART, false), (0, true), (SA_RESTART, true)] {
                    assert!(!slept(flags, timeout, first), "{round} {flags} {timeout} {first:?}");
                }
            }
        }
    }

    #[test]
    fn without_a_signal_only_the_answer_ends_the_sleep() {
        for round in 0..2000u32 {
            let waiter = Arc::new(Waiter::default());
            let answer = waiter.answer();
            let runtime = std::thread::spawn(move || {
                for _ in 0..round % 50 { std::hint::spin_loop(); }
                answer.partial();
                for _ in 0..round % 70 { std::hint::spin_loop(); }
                drop(answer);
            });
            assert!(waiter.sleep(round % 2 == 0, true), "{round}");
            runtime.join().unwrap();
        }
    }
}
