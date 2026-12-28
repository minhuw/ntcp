use crate::Instant;
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BufferMemory {
    pub low: usize,
    pub pressure: usize,
    pub high: usize,
}

impl BufferMemory {
    pub(crate) fn resolve(high: usize, pressure: Option<usize>, low: Option<usize>) -> Self {
        Self {
            low: low.unwrap_or(high / 2),
            pressure: pressure.unwrap_or(high / 3 * 2 + high % 3 * 2 / 3),
            high,
        }
    }
}

impl fmt::Display for BufferMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.low, self.pressure, self.high)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryCounters {
    pub buffer_bytes: usize,
    pub memory_pressure: bool,
    pub memory_pressures: u64,
    pub memory_pressure_us: u64,
    pub memory_throttled_writes: u64,
    pub memory_refused_opens: u64,
    pub memory_refused_growths: u64,
    pub ledger_split_refusals: u64,
    pub prune_called: u64,
    pub rcv_pruned: u64,
    pub ofo_pruned: u64,
    pub rcv_collapsed: u64,
    pub rcv_queue_drops: u64,
    pub ofo_drops: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReceiveMemoryEvents {
    pub rcv_pruned: u64,
    pub ofo_pruned: u64,
    pub rcv_collapsed: u64,
    pub rcv_queue_drops: u64,
    pub ofo_drops: u64,
    pub pruned_frames: u64,
    pub pruned_bytes: u64,
    // Keep last to share the cache line of the following Connection::last_discovery tag.
    pub prune_called: u64,
}

impl ReceiveMemoryEvents {
    pub(crate) fn add(&mut self, other: Self) {
        self.prune_called += other.prune_called;
        self.rcv_pruned += other.rcv_pruned;
        self.ofo_pruned += other.ofo_pruned;
        self.rcv_collapsed += other.rcv_collapsed;
        self.rcv_queue_drops += other.rcv_queue_drops;
        self.ofo_drops += other.ofo_drops;
        self.pruned_frames += other.pruned_frames;
        self.pruned_bytes += other.pruned_bytes;
    }
}

#[derive(Clone)]
pub struct SharedBufferMemory {
    group: Arc<Group>,
}

struct Group {
    allocated: AtomicUsize,
    low: AtomicUsize,
    pressure: AtomicUsize,
    high: AtomicUsize,
    summed: bool,
    batch: usize,
    sockets: AtomicUsize,
    pressure_since: AtomicU64,
    pressures: AtomicU64,
    pressure_ticks: AtomicU64,
    returns: AtomicU64,
    owners: Box<[Owner]>,
}

struct Owner {
    taken: AtomicBool,
    waiting: AtomicBool,
}

impl SharedBufferMemory {
    pub const DEFAULT_BATCH: usize = 1 << 20;

    pub fn new(
        owners: usize,
        memory: Option<BufferMemory>,
        batch: usize,
    ) -> Result<Self, crate::Error> {
        if owners == 0
            || batch == 0
            || memory.is_some_and(|m| m.low >= m.pressure || m.pressure > m.high)
        {
            return Err(crate::Error::InvalidArgument);
        }
        let mut list = Vec::new();
        list.try_reserve_exact(owners).map_err(|_| crate::Error::NoMemory)?;
        list.resize_with(owners, || Owner {
            taken: AtomicBool::new(false),
            waiting: AtomicBool::new(false),
        });
        let m = memory.unwrap_or(BufferMemory { low: 0, pressure: 0, high: 0 });
        Ok(Self {
            group: Arc::new(Group {
                allocated: AtomicUsize::new(0),
                low: AtomicUsize::new(m.low),
                pressure: AtomicUsize::new(m.pressure),
                high: AtomicUsize::new(m.high),
                summed: m.high == 0,
                batch,
                sockets: AtomicUsize::new(0),
                pressure_since: AtomicU64::new(0),
                pressures: AtomicU64::new(0),
                pressure_ticks: AtomicU64::new(0),
                returns: AtomicU64::new(0),
                owners: list.into_boxed_slice(),
            }),
        })
    }

    pub fn buffer_bytes(&self) -> usize {
        self.group.allocated.load(Ordering::Relaxed)
    }

    pub fn buffer_memory(&self) -> BufferMemory {
        self.group.memory()
    }

    pub fn memory_pressure(&self) -> bool {
        self.group.pressure_since.load(Ordering::Relaxed) != 0
    }

    pub fn connections(&self) -> usize {
        self.group.sockets.load(Ordering::Relaxed)
    }

    pub fn waiting(&self, owner: usize) -> bool {
        self.group.owners.get(owner).is_some_and(|o| o.waiting.load(Ordering::SeqCst))
    }
}

impl Group {
    fn memory(&self) -> BufferMemory {
        BufferMemory {
            low: self.low.load(Ordering::Relaxed),
            pressure: self.pressure.load(Ordering::Relaxed),
            high: self.high.load(Ordering::Relaxed),
        }
    }

    fn returned(&self) {
        self.returns.fetch_add(1, Ordering::SeqCst);
    }

    fn enter(&self, now: Instant) {
        if self
            .pressure_since
            .compare_exchange(0, now.saturating_add(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            self.pressures.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn leave(&self, now: Instant) -> bool {
        if self.pressure_since.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let since = self.pressure_since.swap(0, Ordering::Relaxed);
        if since == 0 {
            return false;
        }
        self.pressure_ticks.fetch_add(now.saturating_sub(since - 1), Ordering::Relaxed);
        self.returned();
        true
    }
}

struct Share {
    group: Arc<Group>,
    owner: usize,
    reserve: isize,
    limits: BufferMemory,
    changing_limits: bool,
    seen: u64,
    returned: bool,
    waiting: bool,
}

pub(crate) const COLLAPSE_CHUNK_BYTES: usize = 4096;
pub(crate) const NETWORK_RESERVE: usize =
    ntcp_buffer::ChunkArena::FIRST_PAGE_BYTES + COLLAPSE_CHUNK_BYTES;

pub(crate) struct Budget {
    charged: usize,
    reserved: usize,
    sockets: u32,
    socket_reserve: u32,
    /// Room this owner sets aside until it charges the unread data at the end of the burst.
    /// Other owners of a shared budget can still take that room. The promises can therefore
    /// overshoot the limit by at most one burst per owner.
    promised: u32,
    shared_counts: bool,
    pressure_since: u64,
    pressures: u64,
    pressure_ticks: u64,
    share: Option<Share>,
}

const _: () = {
    if core::mem::size_of::<usize>() == 8 {
        assert!(core::mem::size_of::<Budget>() == 120);
        assert!(NETWORK_RESERVE == 7840);
    }
};

impl Budget {
    pub(crate) fn new() -> Self {
        Self {
            charged: 0,
            reserved: 0,
            sockets: 0,
            socket_reserve: 0,
            promised: 0,
            shared_counts: false,
            pressure_since: 0,
            pressures: 0,
            pressure_ticks: 0,
            share: None,
        }
    }

    pub(crate) fn set_socket_reserve(&mut self, bytes: usize) {
        assert_eq!(self.sockets, 0, "a reserve changes only before connections open");
        self.socket_reserve = u32::try_from(bytes).expect("socket reserve fits in u32");
    }

    #[inline]
    pub(crate) fn reserve_for(&self, sockets: usize) -> usize {
        if sockets == 0 || self.socket_reserve == 0 {
            0
        } else {
            NETWORK_RESERVE.saturating_add(sockets.saturating_mul(self.socket_reserve as usize))
        }
    }

    #[inline]
    pub(crate) fn reserved(&self) -> usize {
        if self.shared_counts { 0 } else { self.reserved }
    }

    #[inline]
    pub(crate) fn open_reserve_delta(&self) -> usize {
        if self.shared_counts { 0 } else { self.next_reserve() }
    }

    fn next_reserve(&self) -> usize {
        if self.reserved == 0 { self.reserve_for(1) } else { self.socket_reserve as usize }
    }

    /// The connection takes and sends no more data. This comes once for each, at the latest before
    /// [`Self::close_socket`].
    pub(crate) fn end_reserve(&mut self) {
        self.reserved -= self.socket_reserve as usize;
        if self.reserved == NETWORK_RESERVE { self.reserved = 0; }
    }

    /// What is set aside, also while a group doesn't count it.
    pub(crate) fn own_reserve(&self) -> usize {
        self.reserved
    }

    pub(crate) fn in_group(&self) -> bool {
        self.share.is_some()
    }

    #[inline]
    pub(crate) fn is_shared_counts(&self) -> bool {
        self.shared_counts
    }

    pub(crate) fn share(
        &mut self,
        shared: &SharedBufferMemory,
        owner: usize,
        own: BufferMemory,
        now: Instant,
    ) -> Result<(), crate::Error> {
        let group = &shared.group;
        if self.share.is_some()
            || group.owners.get(owner).is_none_or(|o| o.taken.swap(true, Ordering::Acquire))
        {
            return Err(crate::Error::InvalidArgument);
        }
        let limits = if group.summed {
            group.low.fetch_add(own.low, Ordering::Relaxed);
            group.pressure.fetch_add(own.pressure, Ordering::Relaxed);
            group.high.fetch_add(own.high, Ordering::Relaxed);
            own
        } else {
            group.memory()
        };
        group.allocated.fetch_add(self.charged, Ordering::Relaxed);
        group.sockets.fetch_add(self.sockets as usize, Ordering::Relaxed);
        self.shared_counts = group.owners.len() > 1;
        self.share = Some(Share {
            group: group.clone(),
            owner,
            reserve: 0,
            limits,
            changing_limits: group.summed && self.shared_counts,
            seen: group.returns.load(Ordering::SeqCst),
            returned: false,
            waiting: false,
        });
        self.pressure_since = if self.shared_counts {
            0
        } else {
            group.pressure_since.load(Ordering::Relaxed)
        };
        let memory = self.ordinary_memory(own);
        self.raise(0, now, memory);
        Ok(())
    }

    pub(crate) fn charged(&self) -> usize {
        self.charged
    }

    pub(crate) fn memory(&self, own: BufferMemory) -> BufferMemory {
        match &self.share {
            Some(s) if s.changing_limits => s.group.memory(),
            Some(s) => s.limits,
            None => own,
        }
    }

    #[inline]
    pub(crate) fn ordinary_memory(&self, own: BufferMemory) -> BufferMemory {
        let m = self.memory(own);
        if self.shared_counts {
            return m;
        }
        let high = m.high.saturating_sub(self.reserved);
        BufferMemory {
            low: m.low.min(high),
            pressure: m.pressure.min(high),
            high,
        }
    }

    pub(crate) fn high(&self, own: usize) -> usize {
        match &self.share {
            Some(s) if s.changing_limits => s.group.high.load(Ordering::Relaxed),
            Some(s) => s.limits.high,
            None => own,
        }
    }

    #[inline]
    pub(crate) fn ordinary_high(&self, own: usize) -> usize {
        self.high(own).saturating_sub(self.reserved())
    }

    pub(crate) fn allocated(&self) -> usize {
        let own = self.promised as usize;
        if !self.shared_counts {
            return self.charged + own;
        }
        let s = self.share.as_ref().unwrap();
        s.group.allocated.load(Ordering::Relaxed).saturating_add_signed(s.reserve) + own
    }

    #[inline]
    pub(crate) fn charged_plus(&self, promise: usize) -> usize {
        if !self.shared_counts {
            return self.charged.saturating_add(promise);
        }
        let s = self.share.as_ref().unwrap();
        s.group
            .allocated
            .load(Ordering::Relaxed)
            .saturating_add_signed(s.reserve)
            .saturating_add(promise)
    }

    #[inline]
    pub(crate) fn local_low_room(&self, own: impl FnOnce() -> BufferMemory) -> usize {
        if self.shared_counts {
            return 0;
        }
        let m = self.share.as_ref().map_or_else(own, |s| s.limits);
        m.low
            .min(m.high.saturating_sub(self.reserved))
            .saturating_sub(self.charged + self.promised as usize)
    }

    /// Takes `bytes` from the limit before they are allocated, if they fit below `high`. Only this,
    /// [`Self::take_low`] and [`Self::promise`] raise the count of an owner without a group:
    /// [`Self::settle`] can only give back. A group's count isn't raised here. Its members look at it
    /// beforehand and add to it afterwards.
    #[inline]
    pub(crate) fn take(&mut self, bytes: usize, high: usize) -> bool {
        let fits = bytes <= high.saturating_sub(self.allocated());
        if fits && !self.shared_counts {
            self.charged += bytes;
        }
        fits
    }

    /// [`Self::take`] as long as the count stays low, which most often is all there is to ask.
    #[inline]
    pub(crate) fn take_low(&mut self, bytes: usize, own: impl FnOnce() -> BufferMemory) -> bool {
        let fits = bytes <= self.local_low_room(own);
        if fits {
            self.charged += bytes;
        }
        fits
    }

    /// Ends a [`Self::take`] of `taken`: what was `old` is `new` by now. True if that gave memory back.
    #[inline]
    pub(crate) fn settle(
        &mut self,
        taken: usize,
        (old, new): (usize, usize),
        now: Instant,
        memory: impl FnOnce(&Self) -> BufferMemory,
    ) -> bool {
        if !self.shared_counts {
            debug_assert!(new <= old + taken, "{old} to {new} with {taken} taken");
            self.charged -= taken;
        }
        if new == old {
            return false;
        }
        let memory = memory(self);
        if new > old {
            self.raise(new - old, now, memory);
        } else {
            self.reduce(old - new, now, memory.low);
        }
        new < old
    }

    /// Sets `bytes` aside for what a burst brings, in place of what was set aside before, if they fit
    /// below `high`.
    #[inline]
    pub(crate) fn promise(&mut self, bytes: usize, high: usize) -> bool {
        debug_assert!(bytes <= u32::MAX as usize);
        let fits = self.charged_plus(bytes) <= high;
        if fits {
            self.promised = bytes as u32;
        }
        fits
    }

    /// Makes up to `bytes` of the promise a [`Self::take`], for [`Self::settle`].
    #[inline]
    pub(crate) fn take_promised(&mut self, bytes: usize) -> usize {
        let taken = bytes.min(self.promised as usize);
        self.promised -= taken as u32;
        if !self.shared_counts {
            self.charged += taken;
        }
        taken
    }

    #[inline]
    pub(crate) fn shrink_promise_to(&mut self, bytes: usize) {
        debug_assert!(bytes <= self.promised as usize);
        self.promised = bytes as u32;
    }

    #[inline]
    pub(crate) fn promised_bytes(&self) -> usize {
        self.promised as usize
    }

    pub(crate) fn sockets(&self) -> usize {
        if self.shared_counts {
            self.share.as_ref().unwrap().group.sockets.load(Ordering::Relaxed)
        } else {
            self.sockets as usize
        }
    }

    pub(crate) fn sockets_local(&self) -> usize {
        self.sockets as usize
    }

    pub(crate) fn open_socket(&mut self) {
        self.sockets += 1;
        self.reserved += self.next_reserve();
        if let Some(s) = &self.share {
            s.group.sockets.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn close_socket(&mut self) {
        self.sockets -= 1;
        if let Some(s) = &self.share {
            s.group.sockets.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn under_pressure(&self) -> bool {
        if self.shared_counts {
            self.share.as_ref().unwrap().group.pressure_since.load(Ordering::Relaxed) != 0
        } else {
            self.pressure_since != 0
        }
    }

    fn raise(&mut self, bytes: usize, now: Instant, memory: BufferMemory) {
        self.charged += bytes;
        if let Some(s) = &mut self.share {
            s.reserve += bytes as isize;
            if s.reserve >= s.group.batch as isize {
                s.group.allocated.fetch_add(s.reserve as usize, Ordering::Relaxed);
                s.reserve = 0;
            }
        }
        let allocated = self.allocated();
        if allocated > memory.pressure {
            self.enter(now);
        } else if (self.shared_counts || self.pressure_since != 0) && allocated <= memory.low {
            self.leave(now);
        }
    }

    pub(crate) fn reduce(&mut self, bytes: usize, now: Instant, own_low: usize) {
        self.charged -= bytes;
        if let Some(s) = &mut self.share {
            s.reserve -= bytes as isize;
            if s.reserve <= -(s.group.batch as isize) {
                s.group.allocated.fetch_sub(s.reserve.unsigned_abs(), Ordering::Relaxed);
                s.reserve = 0;
                s.group.returned();
                s.returned = true;
            }
        }
        if !self.shared_counts && self.pressure_since == 0 {
            return;
        }
        let low = match &self.share {
            Some(s) if s.changing_limits => s.group.low.load(Ordering::Relaxed),
            Some(s) => {
                if self.shared_counts {
                    s.limits.low
                } else {
                    s.limits.low.min(s.limits.high.saturating_sub(self.reserved))
                }
            }
            None => own_low,
        };
        if self.allocated() <= low {
            self.leave(now);
        }
    }

    pub(crate) fn attempted(&mut self, total: usize, now: Instant, memory: BufferMemory) {
        if total > memory.pressure {
            self.enter(now);
        }
    }

    fn enter(&mut self, now: Instant) {
        if let Some(s) = &self.share {
            if !self.shared_counts {
                if self.pressure_since != 0 {
                    return;
                }
                self.pressure_since = now.saturating_add(1);
            }
            s.group.enter(now);
        } else if self.pressure_since == 0 {
            self.pressure_since = now.saturating_add(1);
            self.pressures += 1;
        }
    }

    fn leave(&mut self, now: Instant) {
        if let Some(s) = &mut self.share {
            if !self.shared_counts && core::mem::take(&mut self.pressure_since) == 0 {
                return;
            }
            s.returned |= s.group.leave(now);
        } else {
            let since = core::mem::take(&mut self.pressure_since);
            if since != 0 {
                self.pressure_ticks += now.saturating_sub(since - 1);
            }
        }
    }

    pub(crate) fn pressure_totals(&self, now: Instant) -> (u64, u64) {
        let (pressures, ticks, since) = match &self.share {
            Some(s) => (
                s.group.pressures.load(Ordering::Relaxed),
                s.group.pressure_ticks.load(Ordering::Relaxed),
                s.group.pressure_since.load(Ordering::Relaxed).checked_sub(1),
            ),
            None => (self.pressures, self.pressure_ticks, self.pressure_since.checked_sub(1)),
        };
        (pressures, ticks + since.map_or(0, |s| now.saturating_sub(s)))
    }

    /// Whether another member has given something back since [`Self::poll_returns`].
    pub(crate) fn has_returns(&self) -> bool {
        self.share.as_ref().is_some_and(|s| s.group.returns.load(Ordering::SeqCst) != s.seen)
    }

    #[inline]
    pub(crate) fn poll_returns(&mut self) -> bool {
        let Some(s) = &mut self.share else {
            return false;
        };
        let returns = s.group.returns.load(Ordering::SeqCst);
        if returns == s.seen {
            return false;
        }
        s.seen = returns;
        true
    }

    #[inline]
    pub(crate) fn take_returned(&mut self) -> bool {
        self.share.as_mut().is_some_and(|s| core::mem::take(&mut s.returned))
    }

    pub(crate) fn set_waiting(&mut self, waiting: bool) {
        if let Some(s) = &mut self.share
            && s.waiting != waiting
        {
            s.waiting = waiting;
            s.group.owners[s.owner].waiting.store(waiting, Ordering::SeqCst);
        }
    }

    pub(crate) fn has_group_waiters(&self) -> bool {
        self.share.as_ref().is_some_and(|s| {
            if self.shared_counts {
                s.group.owners.iter().any(|o| o.waiting.load(Ordering::Relaxed))
            } else {
                s.waiting
            }
        })
    }

    pub(crate) fn leave_group(&mut self, now: Instant) -> bool {
        let Some(s) = self.share.take() else {
            return false;
        };
        let group = &s.group;
        let published = self.charged.checked_add_signed(-s.reserve).unwrap();
        group.allocated.fetch_sub(published, Ordering::Relaxed);
        group.sockets.fetch_sub(self.sockets as usize, Ordering::Relaxed);
        self.shared_counts = false;
        self.pressure_since = 0;
        if group.summed {
            group.low.fetch_sub(s.limits.low, Ordering::Relaxed);
            group.pressure.fetch_sub(s.limits.pressure, Ordering::Relaxed);
            group.high.fetch_sub(s.limits.high, Ordering::Relaxed);
        }
        let owner = &group.owners[s.owner];
        owner.waiting.store(false, Ordering::SeqCst);
        if group.allocated.load(Ordering::Relaxed) <= group.low.load(Ordering::Relaxed) {
            group.leave(now);
        }
        group.returned();
        owner.taken.store(false, Ordering::Release);
        true
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;

    const ZERO_MEM: BufferMemory = BufferMemory { low: 0, pressure: 0, high: 0 };

    #[test]
    fn share_and_budget_sizes_and_sole_owner_fast_path() {
        assert_eq!(core::mem::size_of::<Share>(), core::mem::size_of::<Option<Share>>());
        assert!(core::mem::size_of::<Share>() <= 8 * core::mem::size_of::<usize>());
        assert!(core::mem::size_of::<Budget>() <= 16 * core::mem::size_of::<usize>());

        let own = BufferMemory { low: 300, pressure: 500, high: 900 };
        for fixed in [Some(BufferMemory { low: 200, pressure: 400, high: 600 }), None] {
            let exp = fixed.unwrap_or(own);
            let shared = SharedBufferMemory::new(1, fixed, 64).unwrap();
            let mut b = Budget::new();
            b.open_socket();
            b.raise(150, 1, own);
            assert_eq!((b.allocated(), b.sockets()), (150, 1));
            b.share(&shared, 0, own, 2).unwrap();
            assert!(!b.shared_counts && !b.share.as_ref().unwrap().changing_limits);
            assert_eq!((b.memory(own), b.high(own.high), b.allocated()), (exp, exp.high, b.charged()));
            b.open_socket();
            b.raise(400, 10, exp);
            assert_eq!((b.allocated(), b.sockets(), b.under_pressure()), (550, 2, true));
            b.reduce(550 - (exp.low + 1), 20, usize::MAX);
            assert!(b.under_pressure());
            b.reduce(1, 30, 0);
            assert_eq!((b.allocated(), b.under_pressure()), (exp.low, false));
            b.close_socket();
            assert!(b.leave_group(40) && !b.shared_counts);
            assert_eq!((shared.buffer_bytes(), shared.connections()), (0, 0));
            b.raise(400, 50, own);
            assert!(b.under_pressure());
            b.reduce(b.charged() - own.low, 60, own.low);
            assert!(!b.under_pressure());
        }
    }

    #[test]
    fn two_thread_owner_handoff_and_shared_group_quiescence() {
        for summed in [false, true] {
            let fixed = (!summed).then_some(BufferMemory { low: 400, pressure: 800, high: 1600 });
            let shared = SharedBufferMemory::new(2, fixed, 128).unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let state = Arc::new(Mutex::new([(0usize, 0isize, 0usize); 2]));
            thread::scope(|scope| {
                for tid in 0..2usize {
                    let (shared, barrier, state) = (shared.clone(), barrier.clone(), state.clone());
                    scope.spawn(move || {
                        let own = BufferMemory { low: 200 + tid * 100, pressure: 400 + tid * 100, high: 800 + tid * 200 };
                        let mut b = Budget::new();
                        b.open_socket();
                        b.raise(50 + tid * 20, 1, own);
                        b.share(&shared, tid, own, 2).unwrap();
                        assert!(b.shared_counts && b.share.as_ref().unwrap().changing_limits == summed);
                        let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ (tid as u64 + 1);
                        let mut next = || { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1); seed };
                        for round in 0..16u64 {
                            for step in 0..64u64 {
                                let now = round * 100 + step + 10;
                                match next() % 4 {
                                    0 => { let m = b.memory(own); b.raise((next() % 200) as usize + 1, now, m); }
                                    1 if b.charged() > 0 => b.reduce(((next() % 200) as usize + 1).min(b.charged()), now, own.low),
                                    2 => b.open_socket(),
                                    _ if b.sockets > 0 => b.close_socket(),
                                    _ => {}
                                }
                            }
                            barrier.wait();
                            state.lock().unwrap()[tid] = (b.charged(), b.share.as_ref().unwrap().reserve, b.sockets as usize);
                            barrier.wait();
                            if tid == 0 {
                                let st = *state.lock().unwrap();
                                assert_eq!(st.iter().map(|&(c, r, _)| c.checked_add_signed(-r).unwrap()).sum::<usize>(), shared.buffer_bytes());
                                assert_eq!(st.iter().map(|&(_, _, s)| s).sum::<usize>(), shared.connections());
                                let exp = fixed.unwrap_or(BufferMemory { low: 500, pressure: 900, high: 1800 });
                                assert_eq!(shared.buffer_memory(), exp);
                            }
                            barrier.wait();
                        }
                        assert!(b.leave_group(10_000) && !b.shared_counts);
                    });
                }
            });
            assert_eq!((shared.buffer_bytes(), shared.connections()), (0, 0));
            if summed {
                assert_eq!(shared.buffer_memory(), ZERO_MEM);
            }
        }

        for summed in [false, true] {
            let fixed = (!summed).then_some(BufferMemory { low: 256, pressure: 512, high: 1024 });
            let shared = SharedBufferMemory::new(1, fixed, 64).unwrap();
            thread::scope(|scope| {
                for tid in 0..2usize {
                    let shared = shared.clone();
                    scope.spawn(move || {
                        let own = BufferMemory { low: 128 + tid * 64, pressure: 384 + tid * 64, high: 768 + tid * 128 };
                        for round in 0..200usize {
                            let now = (round * 4 + tid) as u64;
                            let mut b = Budget::new();
                            b.open_socket();
                            let initial = 30 + tid * 17;
                            b.raise(initial, now, own);
                            while b.share(&shared, 0, own, now).is_err() {
                                thread::yield_now();
                            }
                            assert!(!b.shared_counts);
                            assert_eq!((b.allocated(), shared.buffer_bytes(), b.sockets(), shared.connections()), (b.charged(), initial, 1, 1));
                            assert_eq!(b.memory(own), fixed.unwrap_or(own));
                            let mem = b.memory(own);
                            b.raise(450, now + 1, mem);
                            assert_eq!(b.allocated(), b.charged());
                            b.reduce(400, now + 2, own.low);
                            assert_eq!(b.allocated(), b.charged());
                            b.close_socket();
                            assert_eq!((b.sockets(), shared.connections()), (0, 0));
                            assert!(b.leave_group(now + 3));
                        }
                    });
                }
            });
            assert_eq!((shared.buffer_bytes(), shared.connections()), (0, 0));
            if summed {
                assert_eq!(shared.buffer_memory(), ZERO_MEM);
            }
        }
    }
}
