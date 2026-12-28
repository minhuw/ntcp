// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! The requests that wait in the runtime.
//!
//! Up to BUDGET of them all get a turn in every pass of the loop, in the order of their
//! arrival. With more, a pass serves those whose deadline has passed, those whose socket has
//! news, and all that are no waits: closes and requests that found their connection's output
//! reserved, whose end no news tells. So nobody waits for idle waiters. SWEEP turns of each
//! pass go round all requests, in case readiness has missed something. Of the waiters on one
//! side of a socket the oldest always comes first.
//!
//! Requests are boxed: they are large, and each turn takes one out and puts it back.
//! A request that has its turn is out of `requests`, but still counted and indexed until it
//! is put back or finished.
use super::*;

const SWEEP: usize = BUDGET / 4;

/// The side of a socket whose readiness a request waits for.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Side { Input, Output }

fn side(op: &Op) -> Side {
    let op = if let Op::Wait(op, _) = op { &**op } else { op };
    match op {
        Op::Read(_) | Op::Peek(_) | Op::ReadTo(..) | Op::Readable | Op::Stage(..) | Op::Skip(..) | Op::Discard(_) | Op::Accept(_) => Side::Input,
        Op::Await(events) if events & EPOLLIN != 0 => Side::Input,
        _ => Side::Output,
    }
}

#[derive(Default)]
pub(super) struct Pending {
    requests: BTreeMap<u64, Box<Request>>,
    by_socket: BTreeSet<(u64, Side, u64)>,
    deadlines: BTreeSet<(MonotonicTime, u64)>,
    restless: BTreeSet<u64>,
    woken: VecDeque<(u64, Side)>,
    marked: HashSet<(u64, Side)>,
    arrivals: u64,
    cursor: u64,
    restless_cursor: u64,
    sweep: usize,
    pub(super) closes: usize,
}

impl Pending {
    pub(super) fn len(&self) -> usize { self.by_socket.len() }
    pub(super) fn waits(&self) -> usize { self.len() - self.restless.len() }
    /// Requests that are neither waits nor closes: their connection's output is reserved.
    pub(super) fn others(&self) -> usize { self.restless.len() - self.closes }
    pub(super) fn has_deadlines(&self) -> bool { !self.deadlines.is_empty() }
    pub(super) fn has_woken(&self) -> bool { !self.woken.is_empty() }

    pub(super) fn push_back(&mut self, request: Request) {
        let arrival = self.arrivals;
        self.arrivals += 1;
        self.closes += usize::from(matches!(request.op, Op::Close));
        if !matches!(request.op, Op::Wait(..)) { self.restless.insert(arrival); }
        self.by_socket.insert((request.id, side(&request.op), arrival));
        if let Some(deadline) = request.deadline { self.deadlines.insert((deadline, arrival)); }
        self.requests.insert(arrival, Box::new(request));
    }
    fn forget(&mut self, arrival: u64, request: &Request) {
        self.closes -= usize::from(matches!(request.op, Op::Close));
        self.restless.remove(&arrival);
        self.by_socket.remove(&(request.id, side(&request.op), arrival));
        if let Some(deadline) = request.deadline { self.deadlines.remove(&(deadline, arrival)); }
    }

    /// Starts a pass and returns the number of its turns.
    pub(super) fn begin_pass(&mut self) -> usize {
        if self.len() <= BUDGET { (self.cursor, self.sweep) = (0, BUDGET); } else { self.sweep = SWEEP; }
        self.requests.len().min(BUDGET)
    }
    /// The next request to get a turn, if any still needs one in this pass.
    pub(super) fn take(&mut self, now: Option<MonotonicTime>, turn: usize) -> Option<(u64, Box<Request>)> {
        // Each of them comes first in some turns, so that none can take them all.
        let arrival = match turn % (BUDGET / SWEEP) {
            0 => self.next_in_turn(),
            1 => self.next_restless(),
            _ => None,
        };
        let arrival = arrival
            .or_else(|| self.expired(now?))
            .or_else(|| self.next_woken())
            .or_else(|| self.next_restless())
            .or_else(|| self.next_in_turn())?;
        Some((arrival, self.requests.remove(&arrival).expect("chosen from the requests")))
    }
    fn expired(&self, now: MonotonicTime) -> Option<u64> {
        self.deadlines.range(..=(now, u64::MAX)).map(|&(_, arrival)| arrival).find(|a| self.requests.contains_key(a))
    }
    fn oldest(&self, (id, side): (u64, Side)) -> Option<u64> {
        self.waiters((id, side)).find(|a| self.requests.contains_key(a))
    }
    fn waiters(&self, (id, side): (u64, Side)) -> impl Iterator<Item = u64> + '_ {
        self.by_socket.range((id, side, 0)..=(id, side, u64::MAX)).map(|&(_, _, arrival)| arrival)
    }
    fn next_woken(&mut self) -> Option<u64> {
        for _ in 0..self.woken.len() {
            let mark = self.woken.pop_front()?;
            let oldest = self.oldest(mark);
            if oldest.is_none() && self.waiters(mark).next().is_some() {
                // All of them have their turn right now; what woke them may be newer.
                self.woken.push_back(mark);
                continue;
            }
            self.marked.remove(&mark);
            if oldest.is_some() { return oldest; }
        }
        None
    }
    fn next_restless(&mut self) -> Option<u64> {
        if self.len() <= BUDGET { return None; }
        let (before, after) = (self.restless.range(..self.restless_cursor), self.restless.range(self.restless_cursor..));
        let arrival = after.chain(before).copied().find(|a| self.requests.contains_key(a))?;
        self.restless_cursor = arrival + 1;
        Some(arrival)
    }
    fn next_in_turn(&mut self) -> Option<u64> {
        self.sweep = self.sweep.checked_sub(1)?;
        let (&arrival, request) = self.requests.range(self.cursor..).next().or_else(|| self.requests.iter().next())?;
        self.cursor = arrival + 1;
        if self.len() <= BUDGET { Some(arrival) } else { self.oldest((request.id, side(&request.op))) }
    }
    pub(super) fn put_back(&mut self, arrival: u64, request: Box<Request>) { self.requests.insert(arrival, request); }
    pub(super) fn finish(&mut self, arrival: u64, request: &Request) {
        self.forget(arrival, request);
        // What let this one go on may be enough for the next.
        self.mark((request.id, side(&request.op)));
    }

    /// The readiness of a socket has changed.
    #[inline]
    pub(super) fn wake(&mut self, id: u64) {
        if self.len() > BUDGET {
            self.mark((id, Side::Input));
            self.mark((id, Side::Output));
        }
    }
    fn mark(&mut self, mark: (u64, Side)) {
        if self.len() > BUDGET && self.waiters(mark).next().is_some() && self.marked.insert(mark) {
            self.woken.push_back(mark);
        }
    }

    /// Takes out the request of a caller that a signal has interrupted, if it still waits.
    pub(super) fn withdraw(&mut self, id: u64, waiter: &std::sync::Arc<Waiter>) -> Option<Box<Request>> {
        let of_caller = |r: &Request| r.waiter.as_ref().is_some_and(|answer| answer.is_for(waiter));
        let arrival = self.by_socket
            .range((id, Side::Input, 0)..=(id, Side::Output, u64::MAX))
            .map(|&(_, _, arrival)| arrival)
            .find(|arrival| self.requests.get(arrival).is_some_and(|r| of_caller(r)))?;
        let request = self.requests.remove(&arrival)?;
        self.finish(arrival, &request);
        Some(request)
    }
    pub(super) fn remove_socket(&mut self, id: u64) -> Vec<Request> {
        let arrivals: Vec<_> = self.by_socket.range((id, Side::Input, 0)..=(id, Side::Output, u64::MAX)).map(|k| k.2).collect();
        let mut removed = Vec::new();
        for arrival in arrivals {
            if let Some(request) = self.requests.remove(&arrival) {
                self.forget(arrival, &request);
                removed.push(*request);
            }
        }
        removed
    }
    pub(super) fn drain(&mut self) -> impl Iterator<Item = Box<Request>> + use<> {
        std::mem::take(self).requests.into_values()
    }
}
#[cfg(test)]
impl Pending {
    pub(super) fn is_empty(&self) -> bool { self.len() == 0 }
}
