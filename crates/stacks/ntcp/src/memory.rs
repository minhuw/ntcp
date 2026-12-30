use crate::Instant;
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering},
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
    /// The sum of the owners' shares and of the packets between them, never above the limit. A sole owner
    /// has no share. For it this is what it holds, but for less than a batch.
    allocated: AtomicUsize,
    /// How much of the shares is set aside as reserves.
    reserved: AtomicUsize,
    limits: BufferMemory,
    batch: usize,
    /// How much of `batch` an owner of a share may take in advance by now, from [`Group::weigh`].
    advance: AtomicUsize,
    weighing: AtomicBool,
    /// Octets of `allocated` that connections have no share of: what owners hold for themselves, and the inboxes.
    fixed: AtomicUsize,
    sockets: AtomicUsize,
    pressure_since: AtomicU64,
    pressures: AtomicU64,
    pressure_ticks: AtomicU64,
    returns: AtomicU64,
    owners: Box<[Owner]>,
    // Counters for devices that still held chunks when their owners left.
    left: AtomicPtr<Left>,
    wake: Option<Box<dyn Fn(Option<usize>) + Send + Sync>>,
}

struct Left(Vec<Departed>);

struct Departed {
    returns: ntcp_buffer::TxChunkReturns,
    held: usize,
    kept: usize,
}

struct Owner {
    state: AtomicU8,
    // The adapter may need room to hand flights to the stack even when no writer is blocked.
    waiting: AtomicU8,
}

impl Owner {
    const FREE: u8 = 0;
    /// The slot is exclusive during both construction and teardown. Neither permits advances.
    const TAKEN: u8 = 1;
    const READY: u8 = 2;

    const WRITER: u8 = 1;
    const HANDOFF: u8 = 2;

    fn set_waiting(&self, reason: u8, waiting: bool) {
        if waiting {
            self.waiting.fetch_or(reason, Ordering::SeqCst);
        } else {
            self.waiting.fetch_and(!reason, Ordering::SeqCst);
        }
    }

    fn take(&self) -> bool {
        self.state.compare_exchange(Self::FREE, Self::TAKEN, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }
}

impl SharedBufferMemory {
    pub const DEFAULT_BATCH: usize = 1 << 20;

    /// A group for up to `owners`, which never hold more than `limits.high` together. An owner takes up to `batch`
    /// more than it needs in advance, or with 0 nothing. That is at most an eighth, for all together, of what the
    /// limit leaves beside [`Self::take_fixed`] and [`crate::Endpoint::charge_fixed`], and nothing while an owner is
    /// missing.
    pub fn new(owners: usize, limits: BufferMemory, batch: usize) -> Result<Self, crate::Error> {
        if owners == 0 || limits.low >= limits.pressure || limits.pressure > limits.high {
            return Err(crate::Error::InvalidArgument);
        }
        let mut list = Vec::new();
        list.try_reserve_exact(owners).map_err(|_| crate::Error::NoMemory)?;
        list.resize_with(owners, || Owner {
            state: AtomicU8::new(Owner::FREE),
            waiting: AtomicU8::new(0),
        });
        Ok(Self {
            group: Arc::new(Group {
                allocated: AtomicUsize::new(0),
                reserved: AtomicUsize::new(0),
                limits,
                batch,
                advance: AtomicUsize::new(0),
                weighing: AtomicBool::new(false),
                fixed: AtomicUsize::new(0),
                sockets: AtomicUsize::new(0),
                pressure_since: AtomicU64::new(0),
                pressures: AtomicU64::new(0),
                pressure_ticks: AtomicU64::new(0),
                returns: AtomicU64::new(0),
                owners: list.into_boxed_slice(),
                left: AtomicPtr::new(core::ptr::null_mut()),
                wake: None,
            }),
        })
    }

    /// Register the adapter's wakeup before sharing the group. When a member drops or its device
    /// gives memory back later, wake waiters except the owner already polling for returns, if any.
    pub fn set_departure_wake(
        &mut self,
        wake: impl Fn(Option<usize>) + Send + Sync + 'static,
    ) -> Result<(), crate::Error> {
        let group = Arc::get_mut(&mut self.group).ok_or(crate::Error::InvalidState)?;
        group.wake = Some(Box::new(wake));
        Ok(())
    }

    /// Collect chunks returned by departed members' devices before checking admission.
    pub fn collect_departed(&self) {
        self.group.collect_left(None);
    }

    pub fn buffer_bytes(&self) -> usize {
        self.group.allocated.load(Ordering::Relaxed)
    }

    pub fn buffer_memory(&self) -> BufferMemory {
        self.group.limits
    }

    pub fn memory_pressure(&self) -> bool {
        self.group.pressure_since.load(Ordering::Relaxed) != 0
    }

    pub fn connections(&self) -> usize {
        self.group.sockets.load(Ordering::Relaxed)
    }

    pub fn waiting(&self, owner: usize) -> bool {
        self.group.owners.get(owner).is_some_and(|o| o.waiting.load(Ordering::SeqCst) & Owner::WRITER != 0)
    }

    /// The writer and handoff bits from the same observation of this owner.
    #[doc(hidden)]
    #[inline]
    pub fn memory_waiters(&self, owner: usize) -> (bool, bool) {
        let bits = self.group.owners[owner].waiting.load(Ordering::SeqCst);
        (bits & Owner::WRITER != 0, bits & Owner::HANDOFF != 0)
    }

    /// Snapshot before a handoff attempt, for comparison with `arm_handoff_wait`.
    #[doc(hidden)]
    #[inline]
    pub fn handoff_returns(&self) -> u64 {
        self.group.returns.load(Ordering::SeqCst)
    }

    /// The adapter registers its own wait independently of the endpoint's writers.
    #[doc(hidden)]
    pub fn set_handoff_waiting(&self, owner: usize, waiting: bool) {
        if waiting {
            self.arm_handoff_wait(owner);
        } else {
            let slot = &self.group.owners[owner];
            if slot.waiting.load(Ordering::Relaxed) & Owner::HANDOFF != 0 {
                slot.set_waiting(Owner::HANDOFF, false);
            }
        }
    }

    /// Whether this is a new registration, and the return count after registration.
    #[doc(hidden)]
    pub fn arm_handoff_wait(&self, owner: usize) -> (bool, u64) {
        let slot = &self.group.owners[owner];
        let new = slot.waiting.load(Ordering::Relaxed) & Owner::HANDOFF == 0;
        if new { slot.set_waiting(Owner::HANDOFF, true); }
        // A peer calls group.returned() with SeqCst before checking HANDOFF. Either it sees
        // our registration or this load acquires the credit before we recheck room, even
        // when HANDOFF was already set.
        (new, self.handoff_returns())
    }

    #[doc(hidden)]
    pub fn handoff_waiting(&self, owner: usize) -> bool {
        self.memory_waiters(owner).1
    }

    /// Takes room for a packet of `bytes` that one owner hands to another. On its way it counts, but lies in no
    /// share. Whoever receives it goes on with [`crate::Endpoint::take_over_packet`]; if nobody does, its room goes
    /// back with [`Self::return_packet`]. Gives what was taken, or `None` if there is less room. A sole owner
    /// has nobody to hand packets to.
    pub fn take_packet(&self, bytes: usize) -> Option<usize> {
        if self.group.owners.len() == 1 {
            return Some(0);
        }
        let taken = self.group.claim(|free| if bytes <= free { bytes } else { 0 });
        (taken == bytes).then_some(taken)
    }

    /// Takes room for what the group itself holds for good, beside its owners. Zero always succeeds.
    /// Returns false if there is too little room or a sole owner's slot is busy, even during entry.
    /// In a group for one, take this room before joining or use [`crate::Endpoint::charge_fixed`]
    /// for stores that belong to the owner.
    pub fn take_fixed(&self, bytes: usize) -> bool {
        if bytes == 0 { return true; }
        // An owner joining an empty group of one can use the whole limit without asking again.
        // Hold its slot until the claim is visible to the next owner that takes it.
        let sole = (self.group.owners.len() == 1).then(|| &self.group.owners[0]);
        if let Some(owner) = sole && !owner.take() { return false; }
        let taken = self.group.claim(|free| if bytes <= free { bytes } else { 0 }) == bytes;
        if taken {
            self.group.count_fixed(bytes);
        }
        if let Some(owner) = sole {
            owner.state.store(Owner::FREE, Ordering::Release);
        }
        taken
    }

    /// Gives back what [`Self::take_packet`] took for a packet that has been freed, or stays where it was.
    pub fn return_packet(&self, taken: usize) {
        if taken != 0 {
            self.group.allocated.fetch_sub(taken, Ordering::Release);
            self.group.returned();
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        drop(self.take_left());
    }
}

impl Group {
    // Transfer the entire list to one collector. Poll counters outside any lock.
    fn take_left(&self) -> Option<Box<Left>> {
        let ptr = self.left.swap(core::ptr::null_mut(), Ordering::Acquire);
        // SAFETY: put_left publishes an owned box. Only the swap that removes it can
        // access it again, and TxChunkReturns is Send.
        (!ptr.is_null()).then(|| unsafe { Box::from_raw(ptr) })
    }

    fn put_left(&self, mut left: Box<Left>) {
        loop {
            let ptr = Box::into_raw(left);
            if self.left.compare_exchange(core::ptr::null_mut(), ptr, Ordering::Release, Ordering::Relaxed).is_ok() {
                return;
            }
            // SAFETY: on failure the box was never published. Merge any other departures.
            left = unsafe { Box::from_raw(ptr) };
            if let Some(mut more) = self.take_left() { left.0.append(&mut more.0); }
        }
    }

    fn collect_left(&self, polling: Option<usize>) {
        if self.left.load(Ordering::Relaxed).is_null() { return; }
        let Some(mut left) = self.take_left() else { return };
        let mut back = 0;
        left.0.retain_mut(|device| {
            let bytes = device.returns.take_returned();
            back += bytes;
            device.held -= bytes;
            if device.held == 0 { back += device.kept; }
            device.held != 0
        });
        if !left.0.is_empty() { self.put_left(left); }
        // The last return also drops the counter before the cache allowance goes back.
        if back != 0 {
            self.allocated.fetch_sub(back, Ordering::Release);
            self.returned();
            if let Some(wake) = &self.wake { wake(polling); }
        }
    }

    fn returned(&self) {
        self.returns.fetch_add(1, Ordering::SeqCst);
    }

    fn count_fixed(&self, bytes: usize) {
        self.weigh(|| { self.fixed.fetch_add(bytes, Ordering::Relaxed); });
    }

    /// Only joins, departures and changes to the fixed stores publish a new allowance. Serialize
    /// those updates so nobody can publish an old sum after a different member has taken a slot.
    /// Packet processing only reads `advance`. Nothing that can wait or fail runs inside `change`.
    fn weigh(&self, change: impl FnOnce()) {
        while self.weighing.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        self.advance.store(0, Ordering::Relaxed);
        change();
        if self.owners.iter().all(|o| o.state.load(Ordering::Relaxed) == Owner::READY) {
            let rest = self.limits.high - self.fixed.load(Ordering::Relaxed);
            self.advance.store(self.batch.min(rest / 8 / self.owners.len()), Ordering::Relaxed);
        }
        self.weighing.store(false, Ordering::Release);
    }

    /// Counts as much more as `amount` takes of what is free, in one step, so that two owners can't take the same
    /// room. Whoever gets room comes after those who freed the memory before they gave it back.
    fn claim(&self, amount: impl Fn(usize) -> usize) -> usize {
        let high = self.limits.high;
        let before = self.allocated.try_update(Ordering::Acquire, Ordering::Relaxed, |count| {
            Some(amount(high - count)).filter(|&got| got != 0).map(|got| count + got)
        });
        before.map_or(0, |count| amount(high - count))
    }

    fn enter(&self, now: Instant) {
        if self.pressure_since.load(Ordering::Relaxed) == 0 && self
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
    owner: u32,
    /// Whether the group was short of memory when this owner last looked.
    short: bool,
    /// What the group counts for this owner: its share, or the last count a sole owner published.
    reserve: usize,
    /// What the group had free when this owner last looked, and the reserves of the others: by so much
    /// its thresholds lie higher for one who counts all but its own share as used up.
    /// A sole owner keeps its settled charge here, including any takes already counted on entry
    /// until settlement. The difference from `reserve` can be a whole `usize` in either direction.
    slack: usize,
    limits: BufferMemory,
    seen: u64,
    returned: bool,
    waiting: bool,
    /// This owner has found less room than it wanted since [`Budget::take_refused`].
    refused: bool,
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
    promised: u32,
    /// One of several owners in a group. What it holds, has promised and sets aside lies in
    /// its share, and to that it keeps as an owner without a group does to its limit.
    owns_share: bool,
    /// Memory of this owner was freed and hasn't gone back to the group. Only such room is announced when it goes back.
    /// If room was merely taken for a moment, an owner that was refused because of that isn't told: two that wait could
    /// wake each other forever. It tries again when its own timer is due, 2 to 201 ms after each refusal, or before that
    /// when anybody gives back memory that was freed.
    freed: bool,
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
            owns_share: false,
            freed: false,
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
        self.reserved
    }

    #[inline]
    pub(crate) fn open_reserve_delta(&self) -> usize {
        if self.reserved == 0 { self.reserve_for(1) } else { self.socket_reserve as usize }
    }

    /// The connection takes and sends no more data. This comes once for each, at the latest before
    /// [`Self::close_socket`].
    pub(crate) fn end_reserve(&mut self) {
        let before = self.reserved;
        self.reserved -= self.socket_reserve as usize;
        if self.reserved == NETWORK_RESERVE { self.reserved = 0; }
        self.count_reserve(before);
        self.freed = true;
    }

    pub(crate) fn in_group(&self) -> bool {
        self.share.is_some()
    }

    pub(crate) fn begin_share(
        &mut self,
        shared: &SharedBufferMemory,
        owner: usize,
        now: Instant,
        table_reserve: usize,
    ) -> Result<(), crate::Error> {
        let group = &shared.group;
        if self.share.is_some() || !group.owners.get(owner).is_some_and(Owner::take) {
            return Err(crate::Error::InvalidArgument);
        }
        shared.collect_departed();
        // A sole owner has the whole limit, unless the device of the one before it still holds chunks.
        let owns_share = group.owners.len() > 1 || group.allocated.load(Ordering::Relaxed) != 0;
        // First segments and arena growth must still fit beside any promised burst.
        let needed = self.charged.checked_add(self.promised_bytes())
            .and_then(|n| n.checked_add(self.reserved))
            .and_then(|n| n.checked_add(table_reserve));
        let claim = if owns_share {
            needed
        } else {
            // A sole owner protects that room locally. Publish only the charge, including
            // outstanding takes, so settling them later counts each one just once.
            needed.filter(|&n| n <= group.limits.high).map(|_| self.charged)
        };
        let claimed = match claim {
            Some(n) if group.claim(|free| if n <= free { n } else { 0 }) == n => n,
            _ => {
                group.owners[owner].state.store(Owner::FREE, Ordering::Release);
                return Err(crate::Error::NoMemory);
            }
        };
        group.sockets.fetch_add(self.sockets as usize, Ordering::Relaxed);
        self.owns_share = owns_share;
        self.share = Some(Share {
            group: group.clone(),
            owner: owner as u32,
            short: false,
            reserve: claimed,
            slack: claimed,
            limits: group.limits,
            seen: group.returns.load(Ordering::SeqCst),
            returned: false,
            waiting: false,
            refused: false,
        });
        self.count_reserve(0);
        self.pressure_since = if owns_share {
            0
        } else {
            group.pressure_since.load(Ordering::Relaxed)
        };
        let memory = self.ordinary_memory(group.limits);
        self.raise(0, now, memory);
        Ok(())
    }

    pub(crate) fn finish_share(&self) {
        let s = self.share.as_ref().expect("a member has a share");
        s.group.weigh(|| s.group.owners[s.owner as usize].state.store(Owner::READY, Ordering::Relaxed));
    }

    pub(crate) fn owns_share(&self) -> bool {
        self.owns_share
    }

    pub(crate) fn share_bytes(&self) -> usize {
        self.share.as_ref().filter(|_| self.owns_share).map_or(0, |s| s.reserve)
    }

    /// How far the group's count is from its limit and its thresholds, for [`Self::ordinary_memory`]. Once per
    /// drive and with each change of the share, so that all other checks need only this owner's own numbers.
    fn look(&mut self) {
        if !self.owns_share {
            return;
        }
        let s = self.share.as_mut().unwrap();
        let count = s.group.allocated.load(Ordering::Relaxed);
        debug_assert!(count <= s.limits.high, "{count} octets shared at a limit of {}", s.limits.high);
        let reserved = s.group.reserved.load(Ordering::Relaxed);
        // A new reserve of another owner may already be visible here but not in `count`.
        s.slack = s.limits.high - count.saturating_sub(reserved.saturating_sub(self.reserved));
        // As for an owner alone, the reserves can leave less room than there is to the thresholds.
        let ordinary = s.limits.high.saturating_sub(reserved);
        s.limits.low = s.group.limits.low.min(ordinary);
        s.limits.pressure = s.group.limits.pressure.min(ordinary);
        s.short = s.group.pressure_since.load(Ordering::Relaxed) != 0;
    }

    /// Lets the share grow until `used`, as [`Self::allocated`] counts it, fits below `high`: by a batch, or if
    /// that is too much or memory is short by just what is missing. If the group has less, `rest` takes that.
    /// True if all of `used` fits. An owner without a share has all its room already.
    pub(crate) fn reach(&mut self, used: usize, high: usize, rest: bool) -> bool {
        if used <= high {
            return true;
        }
        if !self.owns_share {
            return false;
        }
        let missing = used - high;
        let pressure = self.under_pressure();
        let s = self.share.as_mut().unwrap();
        let batch = missing.max(if pressure { 0 } else { s.group.advance.load(Ordering::Relaxed) });
        let got = s.group.claim(|free| {
            if batch <= free { batch } else if missing <= free { missing } else if rest { free } else { 0 }
        });
        s.reserve += got;
        self.look();
        got >= missing
    }

    /// Makes what a packet from another owner has taken a part of this share, or room that was taken without one.
    pub(crate) fn take_over(&mut self, taken: usize, packet: bool) {
        if let Some(s) = &mut self.share && taken != 0 {
            debug_assert!(self.owns_share);
            s.reserve += taken;
            self.freed |= packet;
        }
    }

    /// What the group has free for whoever takes it first. A look, not a claim.
    pub(crate) fn common_room(&self) -> usize {
        match &self.share {
            Some(s) if self.owns_share => s.limits.high - s.group.allocated.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    /// Gives the group what the share has left over below `high`, but for up to what it may have in advance. While
    /// memory is short or somebody waits for it, all of that. This is the only place where a share shrinks, so what an owner has taken
    /// stays there until its endpoint calls this. What is given back has been freed before, or was never used.
    pub(crate) fn return_unused(&mut self, high: usize, now: Instant) {
        self.return_unused_up_to(high, now, usize::MAX);
    }

    /// A failed allocation can give back only its own claim. The adapter may still need the
    /// earlier room to put flights back. A temporary claim neither wakes writers nor consumes
    /// the notification for memory that was actually freed.
    pub(crate) fn cancel_tx_chunk(&mut self, claimed: usize, high: usize, now: Instant) {
        debug_assert!(self.owns_share);
        let freed = core::mem::take(&mut self.freed);
        self.return_unused_up_to(high, now, claimed);
        self.freed = freed;
    }

    #[inline]
    fn return_unused_up_to(&mut self, high: usize, now: Instant, limit: usize) {
        if !self.owns_share {
            return;
        }
        let short = self.under_pressure();
        let unused = high.saturating_sub(self.allocated());
        let all = short || self.has_group_waiters();
        let s = self.share.as_mut().unwrap();
        let advance = s.group.advance.load(Ordering::Relaxed);
        let keep = if all { 0 } else if unused > advance { advance / 2 } else { unused };
        let back = (unused - keep).min(limit);
        if back != 0 {
            s.reserve -= back;
            s.group.allocated.fetch_sub(back, Ordering::Release);
            if self.freed {
                s.group.returned();
                s.returned = true;
            }
        }
        self.freed &= unused == keep && !all;
        self.look();
        if short {
            self.end_pressure(now);
        }
    }

    /// Ends the group's pressure if its count was low at the last look.
    fn end_pressure(&mut self, now: Instant) {
        let limits = self.share.as_ref().unwrap().limits;
        if self.allocated() <= self.ordinary_memory(limits).low {
            self.leave(now);
        }
    }

    /// Tells the group that this owner sets another amount aside than `before`.
    fn count_reserve(&mut self, before: usize) {
        if let Some(s) = &self.share && self.owns_share {
            s.group.reserved.fetch_add(self.reserved.wrapping_sub(before), Ordering::Relaxed);
            self.look();
        }
    }

    pub(crate) fn charged(&self) -> usize {
        self.charged
    }

    /// The configured group thresholds, before `look` caps the member's copy for reserves.
    pub(crate) fn group_limits(&self) -> Option<BufferMemory> {
        self.share.as_ref().map(|s| s.group.limits)
    }

    pub(crate) fn memory(&self, own: BufferMemory) -> BufferMemory {
        match &self.share {
            Some(s) => s.limits,
            None => own,
        }
    }

    #[inline]
    pub(crate) fn ordinary_memory(&self, own: BufferMemory) -> BufferMemory {
        let m = self.memory(own);
        let high = m.high.saturating_sub(self.reserved);
        if let Some(s) = &self.share && self.owns_share {
            // The thresholds are the group's. An owner that has used up its share isn't at them for that.
            let above = |threshold: usize| threshold.saturating_add(s.slack);
            return BufferMemory { low: above(m.low), pressure: above(m.pressure), high };
        }
        BufferMemory {
            low: m.low.min(high),
            pressure: m.pressure.min(high),
            high,
        }
    }

    pub(crate) fn high(&self, own: usize) -> usize {
        match &self.share {
            Some(s) => s.limits.high,
            None => own,
        }
    }

    #[inline]
    pub(crate) fn ordinary_high(&self, own: usize) -> usize {
        self.high(own).saturating_sub(self.reserved())
    }

    /// What is used up of the limit. An owner with a share counts all but that as used, so that its room is
    /// what it can use without asking.
    pub(crate) fn allocated(&self) -> usize {
        self.counted() + self.promised as usize
    }

    #[inline]
    fn counted(&self) -> usize {
        match &self.share {
            // All charges and promises lie in the share, which lies within the limit.
            Some(s) if self.owns_share => s.limits.high - s.reserve + self.charged,
            _ => self.charged,
        }
    }

    /// Count the request against the limit. Adding it to `used` can overflow even for a small
    /// request: `used` includes all the group's free room until this owner claims it.
    #[inline]
    fn fits(&mut self, used: usize, bytes: usize, high: usize) -> bool {
        high.checked_sub(bytes).is_some_and(|limit| self.reach(used, limit, false))
    }

    #[inline]
    pub(crate) fn local_low_room(&self, own: impl FnOnce() -> BufferMemory) -> usize {
        let m = self.share.as_ref().map_or_else(own, |s| s.limits);
        if self.owns_share {
            let m = self.ordinary_memory(m);
            return m.low.min(m.high).saturating_sub(self.allocated());
        }
        m.low
            .min(m.high.saturating_sub(self.reserved))
            .saturating_sub(self.charged + self.promised as usize)
    }

    /// Takes `bytes` from the limit before they are allocated, if they fit below `high`. Only this,
    /// [`Self::take_low`] and [`Self::promise`] raise the count: [`Self::settle`] can only give back.
    #[inline]
    pub(crate) fn take(&mut self, bytes: usize, high: usize) -> bool {
        let fits = self.fits(self.allocated(), bytes, high) || bytes == 0;
        if fits {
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

    /// Entry counts outstanding takes along with settled charges. Settle any room taken
    /// since then first. The rest was counted on entry and belongs in the old charge.
    #[inline]
    pub(crate) fn counted_take(&self, taken: usize) -> usize {
        if taken != 0 && let Some(s) = &self.share && !self.owns_share {
            taken.saturating_sub(self.charged - s.slack)
        } else {
            0
        }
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
        debug_assert!(new <= old + taken, "{old} to {new} with {taken} taken");
        self.charged -= taken;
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
        // Check the width before `fits` can claim room from the group.
        let Ok(promised) = u32::try_from(bytes) else { return false };
        let fits = self.fits(self.counted(), bytes, high);
        if fits {
            self.promised = promised;
        }
        fits
    }

    /// Makes up to `bytes` of the promise a [`Self::take`], for [`Self::settle`].
    #[inline]
    pub(crate) fn take_promised(&mut self, bytes: usize) -> usize {
        let taken = bytes.min(self.promised as usize);
        self.promised -= taken as u32;
        self.charged += taken;
        taken
    }

    #[inline]
    pub(crate) fn shrink_promise_to(&mut self, bytes: usize) {
        assert!(bytes <= self.promised as usize, "a burst promise can only shrink");
        self.promised = bytes as u32;
    }

    #[inline]
    pub(crate) fn promised_bytes(&self) -> usize {
        self.promised as usize
    }

    /// What connections have no share of: `own` octets of this owner, or all that there is of that in the group.
    pub(crate) fn fixed(&self, own: usize) -> usize {
        if self.owns_share {
            self.share.as_ref().unwrap().group.fixed.load(Ordering::Relaxed)
        } else {
            own
        }
    }

    pub(crate) fn count_fixed(&self, bytes: usize) {
        if let Some(s) = &self.share && bytes != 0 {
            s.group.count_fixed(bytes);
        }
    }

    pub(crate) fn release_fixed(&self, bytes: usize) {
        if let Some(s) = &self.share {
            s.group.weigh(|| { s.group.fixed.fetch_sub(bytes, Ordering::Relaxed); });
        }
    }

    pub(crate) fn sockets(&self) -> usize {
        if self.owns_share {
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
        let before = self.reserved;
        self.reserved += self.open_reserve_delta();
        self.count_reserve(before);
        debug_assert!(!self.owns_share || self.allocated() <= self.ordinary_high(0), "a reserve outside the share");
        if let Some(s) = &self.share {
            s.group.sockets.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn close_socket(&mut self) {
        self.sockets -= 1;
        self.freed = true;
        if let Some(s) = &self.share {
            s.group.sockets.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn under_pressure(&self) -> bool {
        if self.owns_share {
            self.share.as_ref().unwrap().group.pressure_since.load(Ordering::Relaxed) != 0
        } else {
            self.pressure_since != 0
        }
    }

    fn raise(&mut self, bytes: usize, now: Instant, memory: BufferMemory) {
        self.charged += bytes;
        if let Some(s) = &mut self.share && !self.owns_share {
            s.slack += bytes;
            if let Some(more) = s.slack.checked_sub(s.reserve) && more >= s.group.batch {
                s.group.allocated.fetch_add(more, Ordering::Relaxed);
                s.reserve = s.slack;
            }
        }
        let allocated = self.allocated();
        if allocated > memory.pressure {
            self.enter_pressure(now);
        } else if self.pressure_since != 0 && allocated <= memory.low {
            self.leave(now);
        }
    }

    pub(crate) fn reduce(&mut self, bytes: usize, now: Instant, own_low: usize) {
        self.charged -= bytes;
        if self.owns_share {
            self.freed = true;
            if self.share.as_ref().unwrap().short {
                self.look();
                self.end_pressure(now);
            }
            return;
        }
        if let Some(s) = &mut self.share {
            s.slack -= bytes;
            if let Some(less) = s.reserve.checked_sub(s.slack) && less >= s.group.batch {
                s.group.allocated.fetch_sub(less, Ordering::Relaxed);
                s.reserve = s.slack;
                s.group.returned();
                s.returned = true;
            }
        }
        self.end_local_pressure(now, own_low);
    }

    /// A canceled take can end pressure from an earlier refusal without freeing any memory.
    #[inline]
    pub(crate) fn end_local_pressure(&mut self, now: Instant, own_low: usize) {
        debug_assert!(!self.owns_share);
        if self.pressure_since == 0 {
            return;
        }
        let low = match &self.share {
            Some(s) => s.limits.low.min(s.limits.high.saturating_sub(self.reserved)),
            None => own_low,
        };
        if self.allocated() <= low {
            self.leave(now);
        }
    }

    /// Write growth can fail in the allocator even below the threshold. Count the full
    /// attempt, including any octets past `usize::MAX` when the share counts free room as used.
    pub(crate) fn attempted_growth(&mut self, before: usize, wanted: usize, now: Instant, memory: BufferMemory) {
        if before.checked_add(wanted).is_none_or(|total| total > memory.pressure.min(memory.high)) {
            self.enter_pressure(now);
        }
    }

    /// A known budget refusal enters pressure even if the threshold itself is `usize::MAX`.
    pub(crate) fn enter_pressure(&mut self, now: Instant) {
        let several = self.owns_share;
        if let Some(s) = &mut self.share {
            (s.short, s.refused) = (true, true);
            if !several {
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
        let several = self.owns_share;
        if let Some(s) = &mut self.share {
            s.short = false;
            if !several && core::mem::take(&mut self.pressure_since) == 0 {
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
        let Some(s) = &self.share else { return false };
        s.group.collect_left(Some(s.owner as usize));
        self.look();
        let s = self.share.as_mut().unwrap();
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

    #[inline]
    pub(crate) fn take_refused(&mut self) -> bool {
        self.share.as_mut().is_some_and(|s| core::mem::take(&mut s.refused))
    }

    pub(crate) fn set_waiting(&mut self, waiting: bool) {
        if let Some(s) = &mut self.share
            && s.waiting != waiting
        {
            s.waiting = waiting;
            s.group.owners[s.owner as usize].set_waiting(Owner::WRITER, waiting);
        }
    }

    pub(crate) fn has_group_waiters(&self) -> bool {
        self.share.as_ref().is_some_and(|s| {
            if self.owns_share {
                s.group.owners.iter().any(|o| o.waiting.load(Ordering::Relaxed) != 0)
            } else {
                s.waiting
            }
        })
    }

    /// Gives the group back what this owner has of it, but for `kept`.
    pub(crate) fn leave_group_but(&mut self, now: Instant, fixed: usize, kept: usize) -> bool {
        let Some(s) = self.share.take() else {
            return false;
        };
        let group = &s.group;
        let owner = &group.owners[s.owner as usize];
        group.weigh(|| {
            owner.state.store(Owner::TAKEN, Ordering::Relaxed);
            group.fixed.fetch_sub(fixed, Ordering::Relaxed);
        });
        if self.owns_share {
            group.reserved.fetch_sub(self.reserved, Ordering::Relaxed);
        }
        if s.reserve < kept {
            // A sole owner can still have up to a batch of charges that it hasn't published.
            // Publish the part that stays with the device before the next owner can join.
            assert!(!self.owns_share && kept <= self.charged);
            group.allocated.fetch_add(kept - s.reserve, Ordering::Release);
        } else {
            group.allocated.fetch_sub(s.reserve - kept, Ordering::Release);
        }
        group.sockets.fetch_sub(self.sockets as usize, Ordering::Relaxed);
        (self.owns_share, self.freed) = (false, false);
        self.pressure_since = 0;
        owner.waiting.store(0, Ordering::SeqCst);
        let set_aside = group.reserved.load(Ordering::Relaxed);
        if group.allocated.load(Ordering::Relaxed).saturating_sub(set_aside) <= group.limits.low {
            group.leave(now);
        }
        group.returned();
        owner.state.store(Owner::FREE, Ordering::Release);
        true
    }
}

/// What an owner that ends has of its group's limit, from [`crate::Endpoint::take_buffer_share`]. It counts until
/// [`Self::leave`], so whoever has it frees the rest of what the owner held before.
pub struct LeavingShare {
    pub(crate) budget: Budget,
    pub(crate) fixed: usize,
    pub(crate) now: Instant,
    pub(crate) chunks: Option<(Box<dyn ntcp_buffer::TxChunkSource>, usize)>,
}

impl Drop for LeavingShare {
    fn drop(&mut self) {
        let Some(share) = &self.budget.share else { return };
        // Every join and shared-memory poll can collect later completions, including bare endpoints.
        let group = share.group.clone();
        if let Some((mut source, held)) = self.leave() {
            // The source itself can own the group. Keep only its counter and
            // charge the original cache allowance through the last return.
            let kept = source.kept_bytes();
            let returns = source.detach_returns().expect("device-held chunks need a return counter");
            drop(source);
            group.put_left(Box::new(Left(alloc::vec![Departed { returns, held, kept }])));
        }
        if let Some(wake) = &group.wake { wake(None); }
    }
}

impl LeavingShare {
    /// Leaves the device's outstanding chunks and their source in the count. Returns the source and the octets still
    /// on the device. Give those back with [`SharedBufferMemory::return_packet`] as the device releases them, and
    /// `source.kept_bytes()` once the last one is back and the source has been dropped.
    pub fn leave(&mut self) -> Option<(Box<dyn ntcp_buffer::TxChunkSource>, usize)> {
        let mut left = self.chunks.take();
        if let Some((source, held)) = &mut left { *held -= source.take_returned(); }
        let left = left.filter(|&(_, held)| held != 0);
        let kept = left.as_ref().map_or(0, |(source, held)| source.kept_bytes() + held);
        self.budget.leave_group_but(self.now, self.fixed, kept);
        left
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;

    // A budget exercised on its own has no stores to build or give back.
    impl Budget {
        fn share(&mut self, shared: &SharedBufferMemory, owner: usize, now: Instant) -> Result<(), crate::Error> {
            self.begin_share(shared, owner, now, 0)?;
            self.finish_share();
            Ok(())
        }

        fn leave_group(&mut self, now: Instant) -> bool { self.leave_group_but(now, 0, 0) }
    }

    #[test]
    fn bare_endpoint_gives_the_heap_its_last_chunk_back() {
        let size = ntcp_buffer::HeapChunkSource::DEFAULT_CHUNK_SIZE;
        let high = size + ntcp_buffer::ChunkArena::FIRST_PAGE_BYTES;
        let config = crate::EndpointConfig { max_buffer_bytes: high, ..Default::default() };
        let mut ep = crate::test_support::make_endpoint(config, 1, 0);
        let mut live = 0;
        crate::allocation_tests::counting(&mut live, || {
            assert!(ep.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
        });
        assert_eq!(ep.buffer_bytes(), size + ep.tx_store().arena().storage_bytes());
        assert_eq!(ep.buffer_bytes() + ep.buffer_room(), high);
        assert!(live >= size as isize);
        crate::allocation_tests::counting(&mut live, || {
            assert!(ep.tx_store_mut().release_idle_tail());
            ep.fast_path_tx_released();
        });
        assert_eq!((ep.buffer_bytes(), live), (0, 0));
        assert_eq!(ep.tx_store().kept_bytes(), 0);
    }

    #[test]
    fn bare_endpoint_charges_only_the_installed_source() {
        let source = |size| Box::new(ntcp_buffer::HeapChunkSource::new(size));
        let high = 64 * 256;
        let config = crate::EndpointConfig { max_buffer_bytes: high, ..Default::default() };
        let group = SharedBufferMemory::new(2, config.buffer_memory(), 0).unwrap();
        let mut ep = crate::test_support::make_endpoint(config, 1, 0);
        ep.enable_tx_chunk_source(source(128)).unwrap();
        assert_eq!((ep.buffer_bytes(), ep.buffer_room()), (high / 2, high / 2));
        ep.share_buffer_memory(&group, 0).unwrap();
        for size in [256, 128, 256] {
            ep.enable_tx_chunk_source(source(size)).unwrap();
            assert_eq!(ep.enable_tx_chunk_source(source(257)), Err(crate::Error::NoMemory.into()));
            assert_eq!((ep.tx_store().chunk_size(), ep.buffer_bytes()), (size, 64 * size));
            assert_eq!(group.group.fixed.load(Ordering::Relaxed), 64 * size);
            ep.assert_charge_balanced(0, false);
            ep.take_memory_returned();
            assert_eq!(group.buffer_bytes(), 64 * size);
        }
        drop(ep);
        assert_eq!((group.buffer_bytes(), group.group.fixed.load(Ordering::Relaxed)), (0, 0));
    }

    #[test]
    fn replacement_frees_the_old_cache_before_transferring_its_allowance() {
        use ntcp_buffer::{HeapChunkSource, TxChunk, TxChunkSource};

        fn warm(size: usize) -> HeapChunkSource {
            let mut source = HeapChunkSource::new(size);
            let count = source.kept_bytes() / size;
            drop((0..count).map(|_| source.allocate().unwrap()).collect::<Vec<_>>());
            source
        }

        // Fields drop in declaration order. Read the fixed charge just after the heap freed its cache.
        struct AfterCache(SharedBufferMemory, Arc<AtomicUsize>);
        impl Drop for AfterCache {
            fn drop(&mut self) {
                self.1.store(self.0.group.fixed.load(Ordering::Relaxed), Ordering::Relaxed);
            }
        }
        struct Source { heap: HeapChunkSource, _after: AfterCache }
        impl TxChunkSource for Source {
            fn chunk_size(&self) -> usize { self.heap.chunk_size() }
            fn allocate(&mut self) -> Option<TxChunk> { self.heap.allocate() }
            fn kept_bytes(&self) -> usize { self.heap.kept_bytes() }
            fn take_returned(&mut self) -> usize { self.heap.take_returned() }
            fn detach_returns(&mut self) -> Option<crate::TxChunkReturns> { self.heap.detach_returns() }
        }

        let heap = warm(256);
        let high = heap.kept_bytes();
        let group = SharedBufferMemory::new(2, BufferMemory::resolve(high, None, None), 0).unwrap();
        let mut ep = crate::test_support::make_endpoint(Default::default(), 1, 0);
        ep.share_buffer_memory(&group, 0).unwrap();
        let at_drop = Arc::new(AtomicUsize::new(0));
        let old = Source { heap, _after: AfterCache(group.clone(), at_drop.clone()) };
        ep.enable_tx_chunk_source(Box::new(old)).unwrap();
        assert_eq!(ep.enable_tx_chunk_source(Box::new(warm(257))), Err(crate::Error::NoMemory.into()));
        assert_eq!((at_drop.load(Ordering::Relaxed), ep.buffer_bytes()), (0, high));
        ep.enable_tx_chunk_source(Box::new(warm(128))).unwrap();
        assert_eq!(at_drop.load(Ordering::Relaxed), high);
        assert_eq!((group.group.fixed.load(Ordering::Relaxed), ep.buffer_bytes()), (high / 2, high / 2));
        ep.assert_charge_balanced(0, false);
    }

    #[test]
    fn live_leave_keeps_the_source_and_embedding_charge_on_rejoin() {
        let first = SharedBufferMemory::new(2, BufferMemory::resolve(1024, None, None), 0).unwrap();
        let smaller = SharedBufferMemory::new(1, BufferMemory::resolve(256, None, None), 0).unwrap();
        let mut ep = crate::test_support::make_endpoint(Default::default(), 1, 0);
        ep.share_buffer_memory(&first, 0).unwrap();
        ep.enable_tx_chunk_source(Box::new(ntcp_buffer::HeapChunkSource::new(8))).unwrap();
        ep.set_embedding_charge(1);
        assert!(ep.leave_buffer_memory());
        assert_eq!((first.buffer_bytes(), ep.buffer_bytes()), (0, 513));
        assert_eq!(ep.share_buffer_memory(&smaller, 0), Err(crate::Error::NoMemory.into()));
        assert_eq!(smaller.group.fixed.load(Ordering::Relaxed), 0);
        ep.enable_tx_chunk_source(Box::new(ntcp_buffer::HeapChunkSource::uncached(8))).unwrap();
        ep.share_buffer_memory(&smaller, 0).unwrap();
        assert_eq!((ep.buffer_bytes(), smaller.buffer_bytes()), (1, 1));
        ep.assert_charge_balanced(0, false);
    }

    #[test]
    fn bare_endpoint_frees_the_source_before_returning_its_share() {
        struct Source(SharedBufferMemory, Arc<AtomicUsize>);
        impl crate::TxChunkSource for Source {
            fn chunk_size(&self) -> usize { 128 }
            fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> { None }
            fn kept_bytes(&self) -> usize { 512 }
            fn take_returned(&mut self) -> usize { 0 }
            fn detach_returns(&mut self) -> Option<crate::TxChunkReturns> { None }
        }
        impl Drop for Source {
            fn drop(&mut self) { self.1.store(self.0.buffer_bytes(), Ordering::Relaxed); }
        }
        let group = SharedBufferMemory::new(2, BufferMemory::resolve(1024, None, None), 0).unwrap();
        for handoff in [false, true] {
            let mut ep = crate::test_support::make_endpoint(Default::default(), 1, 0);
            let at_drop = Arc::new(AtomicUsize::new(0));
            ep.share_buffer_memory(&group, 0).unwrap();
            ep.enable_tx_chunk_source(Box::new(Source(group.clone(), at_drop.clone()))).unwrap();
            if handoff {
                ep.free_buffers();
                assert!(ep.take_buffer_share().unwrap().leave().is_none());
            } else {
                drop(ep);
            }
            assert_eq!((at_drop.load(Ordering::Relaxed), group.buffer_bytes()), (512, 0));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bare_endpoint_leaves_the_source_with_the_last_device_chunk() {
        use ntcp_io::{mem::{AlignedRegion, HugepagePolicy}, slab::{TxChunkSlab, TxChunkSlabSource, TxChunkSlabVtable}};
        const SIZE: usize = 4096;
        static VTABLE: TxChunkSlabVtable<AlignedRegion> = TxChunkSlabVtable::new();
        // A real slab source with one empty block of its own beside the driver's slab.
        struct Source(TxChunkSlabSource<AlignedRegion>, Box<[u8; SIZE]>);
        impl crate::TxChunkSource for Source {
            fn chunk_size(&self) -> usize { self.0.chunk_size() }
            fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> { self.0.allocate() }
            fn kept_bytes(&self) -> usize { self.1.len() }
            fn take_returned(&mut self) -> usize { self.0.take_returned() }
            fn detach_returns(&mut self) -> Option<crate::TxChunkReturns> { self.0.detach_returns() }
        }
        let memory = AlignedRegion::allocate(2 * SIZE, HugepagePolicy::RegularOnly).unwrap();
        let slab = TxChunkSlab::from_memory(memory, 2, SIZE, &VTABLE).unwrap();
        let high = 4 * SIZE;
        for (owners, handoff) in [(1, false), (2, false), (1, true), (2, true)] {
            let group = SharedBufferMemory::new(owners, BufferMemory::resolve(high, None, None), high * 2).unwrap();
            let mut ep = crate::test_support::make_endpoint(Default::default(), 1, 0);
            ep.share_buffer_memory(&group, 0).unwrap();
            ep.enable_tx_chunk_source(Box::new(Source(slab.source(), Box::new([0; SIZE])))).unwrap();
            assert!(ep.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
            let mut pool = ep.tx_store_mut();
            let (chunk, _) = pool.append_to_tail_and_dup(&[1]);
            let (_, dma) = slab.retain_chunk_slice(pool.arena().get(&chunk), 0, 1).unwrap();
            pool.release_drop(chunk);
            if !handoff {
                drop(ep);
                assert_eq!(group.buffer_bytes(), 2 * SIZE);
                let mut next = crate::test_support::make_endpoint(Default::default(), 2, 0);
                next.share_buffer_memory(&group, 0).unwrap();
                assert_eq!(next.buffer_room(), high - 2 * SIZE);
                drop(dma);
                assert!(next.poll_shared_memory());
                assert_eq!((next.buffer_room(), group.buffer_bytes()), (high, 0));
                continue;
            }
            let mut leaving = ep.take_buffer_share().unwrap();
            let (mut source, held) = leaving.leave().unwrap();
            assert_eq!((held, group.buffer_bytes()), (SIZE, 2 * SIZE));
            assert_eq!(source.take_returned(), 0);
            drop(dma);
            group.return_packet(source.take_returned());
            assert_eq!(group.buffer_bytes(), SIZE);
            let kept = source.kept_bytes();
            drop(source);
            group.return_packet(kept);
            assert_eq!(group.buffer_bytes(), 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_observing_source_drops_while_its_device_still_owns_chunks() {
        use ntcp_io::{mem::{AlignedRegion, HugepagePolicy}, slab::{TxChunkSlab, TxChunkSlabSource, TxChunkSlabVtable}};
        const SIZE: usize = 4096;
        const KEPT: usize = 2 * SIZE;
        const HIGH: usize = 16 * SIZE;
        static VTABLE: TxChunkSlabVtable<AlignedRegion> = TxChunkSlabVtable::new();
        struct Source(TxChunkSlabSource<AlignedRegion>, SharedBufferMemory, Arc<[u8; KEPT]>);
        impl crate::TxChunkSource for Source {
            fn chunk_size(&self) -> usize { self.0.chunk_size() }
            fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> { self.0.allocate() }
            fn kept_bytes(&self) -> usize { self.2.len() }
            fn take_returned(&mut self) -> usize { self.0.take_returned() }
            fn detach_returns(&mut self) -> Option<crate::TxChunkReturns> { self.0.detach_returns() }
        }
        impl Drop for Source {
            fn drop(&mut self) {
                // Even a reentrant collector cannot spend the cache while it is being freed.
                self.1.collect_departed();
                assert_eq!(self.1.buffer_bytes(), KEPT + 2 * SIZE);
                assert_eq!(self.1.take_packet(HIGH - KEPT - 2 * SIZE + 1), None);
            }
        }
        let memory = AlignedRegion::allocate(3 * SIZE, HugepagePolicy::RegularOnly).unwrap();
        let slab = TxChunkSlab::from_memory(memory, 3, SIZE, &VTABLE).unwrap();
        for group_first in [true, false] {
            let group = SharedBufferMemory::new(2, BufferMemory::resolve(HIGH, None, None), 0).unwrap();
            let observer = Arc::downgrade(&group.group);
            let mut ep = crate::test_support::make_endpoint(Default::default(), 1, 0);
            ep.share_buffer_memory(&group, 0).unwrap();
            let cache = Arc::new([0; KEPT]);
            let cached = Arc::downgrade(&cache);
            ep.enable_tx_chunk_source(Box::new(Source(slab.source(), group.clone(), cache))).unwrap();
            let [first, last] = [1, 2].map(|byte| {
                assert!(ep.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
                let mut pool = ep.tx_store_mut();
                let (chunk, _) = pool.append_to_tail_and_dup(&[byte]);
                let (_, dma) = slab.retain_chunk_slice(pool.arena().get(&chunk), 0, 1).unwrap();
                pool.release_drop(chunk);
                dma
            });
            drop(ep);
            assert!(cached.upgrade().is_none());
            assert_eq!(group.buffer_bytes(), KEPT + 2 * SIZE);
            if group_first {
                drop(group);
                assert!(observer.upgrade().is_none());
                drop((first, last));
            } else {
                let mut next = crate::test_support::make_endpoint(Default::default(), 2, 0);
                next.share_buffer_memory(&group, 0).unwrap();
                assert_eq!(next.buffer_room(), HIGH - KEPT - 2 * SIZE);
                drop(first);
                assert!(next.poll_shared_memory() && !next.poll_shared_memory());
                assert_eq!(group.buffer_bytes(), KEPT + SIZE);
                assert!(next.take(HIGH - KEPT - SIZE + 1).is_none());
                drop(last);
                assert_eq!(group.buffer_bytes(), KEPT + SIZE);
                assert!(next.poll_shared_memory() && !next.poll_shared_memory());
                assert_eq!((group.buffer_bytes(), next.buffer_room()), (0, HIGH));
            }
            assert_eq!(slab.free_count(), 3);
        }
    }

    #[test]
    fn advances_wait_for_every_store_and_follow_a_replacement_of_another_size() {
        let high = 1 << 20;
        let shared = SharedBufferMemory::new(2, BufferMemory::resolve(high, None, None), high).unwrap();
        let advance = || shared.group.advance.load(Ordering::Relaxed);
        assert!(shared.take_fixed(1_000));
        let mut first = crate::test_support::make_endpoint(Default::default(), 3, 0);
        assert!(first.charge_fixed(5_000));
        first.begin_sharing_buffer_memory(&shared, 0).unwrap();
        for stores in [20_000, 500_000] {
            let mut other = crate::test_support::make_endpoint(Default::default(), 4, 0);
            other.begin_sharing_buffer_memory(&shared, 1).unwrap();
            assert_eq!(advance(), 0);
            assert!(other.charge_fixed(stores));
            assert_eq!(advance(), 0);
            other.finish_sharing_buffer_memory();
            if stores == 20_000 {
                // The first one to take a slot can be the last one ready.
                assert_eq!(advance(), 0);
                first.finish_sharing_buffer_memory();
            }
            assert_eq!(advance(), (high - 1_000 - 5_000 - stores) / 8 / 2);
            drop(other);
            assert_eq!(advance(), 0);
        }
    }

    #[test]
    fn a_sole_owner_keeps_the_limit_from_entry_until_departure() {
        for high in [30, usize::MAX] {
            let group = SharedBufferMemory::new(1, BufferMemory::resolve(high, None, None), 0).unwrap();
            let mut member = crate::test_support::make_endpoint(Default::default(), 3, 0);
            member.begin_sharing_buffer_memory(&group, 0).unwrap();
            assert!(group.take_fixed(0) && !group.take_fixed(1));
            assert!(member.charge_fixed(1));
            member.finish_sharing_buffer_memory();
            assert!(group.take_fixed(0) && !group.take_fixed(1));
            member.set_embedding_charge(high - 1);
            assert_eq!((member.buffer_bytes(), group.buffer_bytes()), (high, high));
            drop(member);
            assert_eq!(group.buffer_bytes(), 0);

            // Both a departure and a failed claim leave the slot available.
            assert!(group.take_fixed(1));
            assert!(!group.take_fixed(high));
            let mut next = crate::test_support::make_endpoint(Default::default(), 4, 0);
            next.share_buffer_memory(&group, 0).unwrap();
            assert_eq!(next.buffer_room(), high - 1);
            assert!(next.take(high).is_none());
        }
    }

    #[test]
    fn several_owners_can_still_share_room_with_a_later_fixed_store() {
        let group = SharedBufferMemory::new(2, BufferMemory::resolve(30, None, None), 0).unwrap();
        let mut a = owner_of(&group, 0, 0);
        let mut b = owner_of(&group, 1, 0);
        assert!(group.take_fixed(1));
        assert!(a.take(20, 30) && !b.take(10, 30) && b.take(9, 30));
        assert_eq!(group.buffer_bytes(), 30);
    }

    #[test]
    fn a_fixed_claim_racing_sole_admission_cannot_take_the_same_room() {
        let limits = BufferMemory::resolve(30, None, None);
        for _ in 0..128 {
            let group = SharedBufferMemory::new(1, limits, 0).unwrap();
            let mut member = Budget::new();
            let start = Barrier::new(2);
            let (joined, fixed) = thread::scope(|scope| {
                let claim = scope.spawn(|| {
                    start.wait();
                    group.take_fixed(1)
                });
                start.wait();
                let joined = member.share(&group, 0, 1);
                (joined, claim.join().unwrap())
            });
            if joined == Err(crate::Error::InvalidArgument) {
                // The claim held the slot. It has finished, so entry can now succeed.
                assert!(fixed);
                member.share(&group, 0, 2).unwrap();
            } else {
                joined.unwrap();
            }
            assert_eq!(member.take(30, 30), !fixed);
            if fixed { assert!(member.take(29, 30)); }
            let taken = 30 - usize::from(fixed);
            member.settle(taken, (0, taken), 3, |_| limits);
            assert_eq!(group.buffer_bytes(), 30);
            assert!(member.leave_group(4));
            assert_eq!(group.buffer_bytes(), usize::from(fixed));
        }
    }

    /// What an owner holds for itself lowers the others' fair share until it leaves, however it does.
    #[test]
    fn what_connections_have_no_share_of_goes_with_its_owner() {
        let shared = SharedBufferMemory::new(2, BufferMemory { low: 1, pressure: 2, high: 1 << 20 }, 0).unwrap();
        let fixed = || shared.group.fixed.load(Ordering::Relaxed);
        assert!(shared.take_fixed(1_000) && !shared.take_fixed(1 << 20));
        let member = |before: bool| {
            let mut a = crate::test_support::make_endpoint(Default::default(), 3, 0);
            if before { assert!(a.charge_fixed(5_000)); }
            a.share_buffer_memory(&shared, 1).unwrap();
            if !before { assert!(a.charge_fixed(5_000)); }
            assert_eq!(fixed(), 6_000);
            a
        };
        for before in [false, true] {
            drop(member(before));
            assert_eq!(fixed(), 1_000);
            assert!(member(before).leave_buffer_memory());
            assert_eq!(fixed(), 1_000);
            assert!(member(before).take_buffer_share().unwrap().leave().is_none());
            assert_eq!((fixed(), shared.buffer_bytes()), (1_000, 1_000));
        }
    }

    #[test]
    fn share_and_budget_sizes_and_sole_owner_fast_path() {
        assert_eq!(core::mem::size_of::<Share>(), core::mem::size_of::<Option<Share>>());
        assert!(core::mem::size_of::<Share>() <= 8 * core::mem::size_of::<usize>());
        assert!(core::mem::size_of::<Budget>() <= 16 * core::mem::size_of::<usize>());

        let own = BufferMemory { low: 300, pressure: 500, high: 900 };
        for exp in [BufferMemory { low: 200, pressure: 400, high: 600 }, own] {
            let shared = SharedBufferMemory::new(1, exp, 64).unwrap();
            let mut b = Budget::new();
            b.open_socket();
            b.raise(150, 1, own);
            assert_eq!((b.allocated(), b.sockets()), (150, 1));
            b.share(&shared, 0, 2).unwrap();
            assert!(!b.owns_share);
            assert_eq!((b.memory(own), b.high(own.high), b.allocated()), (exp, exp.high, b.charged()));
            b.open_socket();
            b.raise(400, 10, exp);
            assert_eq!((b.allocated(), b.sockets(), b.under_pressure()), (550, 2, true));
            b.reduce(550 - (exp.low + 1), 20, usize::MAX);
            assert!(b.under_pressure());
            b.reduce(1, 30, 0);
            assert_eq!((b.allocated(), b.under_pressure()), (exp.low, false));
            b.close_socket();
            assert!(b.leave_group(40));
            assert_eq!((shared.buffer_bytes(), shared.connections()), (0, 0));
            b.raise(400, 50, own);
            assert!(b.under_pressure());
            b.reduce(b.charged() - own.low, 60, own.low);
            assert!(!b.under_pressure());
        }
    }

    #[test]
    fn two_thread_owner_handoff_and_shared_group_quiescence() {
        {
            let limits = BufferMemory { low: 400, pressure: 800, high: 1600 };
            let shared = SharedBufferMemory::new(2, limits, 128).unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let state = Arc::new(Mutex::new([(0usize, 0usize, 0usize); 2]));
            thread::scope(|scope| {
                for tid in 0..2usize {
                    let (shared, barrier, state) = (shared.clone(), barrier.clone(), state.clone());
                    scope.spawn(move || {
                        let own = BufferMemory { low: 200 + tid * 100, pressure: 400 + tid * 100, high: 800 + tid * 200 };
                        let mut b = Budget::new();
                        b.open_socket();
                        b.raise(50 + tid * 20, 1, own);
                        b.share(&shared, tid, 2).unwrap();
                        assert!(b.owns_share);
                        // A full group takes nobody in.
                        barrier.wait();
                        let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ (tid as u64 + 1);
                        let mut next = || { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1); seed };
                        for round in 0..16u64 {
                            for step in 0..64u64 {
                                let now = round * 100 + step + 10;
                                match next() % 4 {
                                    0 => {
                                        let bytes = (next() % 200) as usize + 1;
                                        if b.take(bytes, 1600) { b.settle(bytes, (0, bytes), now, |b| b.ordinary_memory(own)); }
                                        b.return_unused(1600, now);
                                    }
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
                                assert_eq!(st.iter().map(|&(_, r, _)| r).sum::<usize>(), shared.buffer_bytes());
                                assert_eq!(st.iter().map(|&(_, _, s)| s).sum::<usize>(), shared.connections());
                                assert_eq!(shared.buffer_memory(), limits);
                            }
                            barrier.wait();
                        }
                        assert!(b.leave_group(10_000));
                    });
                }
            });
            assert_eq!((shared.buffer_bytes(), shared.connections()), (0, 0));
        }

        {
            let limits = BufferMemory { low: 256, pressure: 512, high: 1024 };
            let shared = SharedBufferMemory::new(1, limits, 64).unwrap();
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
                            while b.share(&shared, 0, now).is_err() {
                                thread::yield_now();
                            }
                            assert_eq!((b.allocated(), shared.buffer_bytes(), b.sockets(), shared.connections()), (b.charged(), initial, 1, 1));
                            assert_eq!(b.memory(own), limits);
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
        }
    }

    fn owner_of(group: &SharedBufferMemory, owner: usize, socket_reserve: usize) -> Budget {
        let mut b = Budget::new();
        b.set_socket_reserve(socket_reserve);
        b.share(group, owner, 1).unwrap();
        b
    }

    #[test]
    fn either_waiter_releases_a_small_advance_without_clearing_the_other() {
        const HIGH: usize = 1 << 20;
        for batch in [1, 4096] {
            for pressure in [false, true] {
                let limits = BufferMemory { low: 0, pressure: if pressure { 1 } else { HIGH }, high: HIGH };
                for writer in [false, true] {
                    for handoff in [false, true] {
                        let group = SharedBufferMemory::new(2, limits, batch).unwrap();
                        let mut a = owner_of(&group, 0, 0);
                        let mut b = owner_of(&group, 1, 0);
                        // Keep one byte charged so that releasing the batch cannot end pressure.
                        let charged = batch + 1;
                        assert!(a.take(charged, HIGH));
                        a.settle(charged, (0, charged), 1, |b| b.ordinary_memory(limits));
                        b.set_waiting(true);
                        group.set_handoff_waiting(1, true);
                        if !writer { b.set_waiting(false); }
                        if !handoff { group.set_handoff_waiting(1, false); }
                        assert_eq!((group.waiting(1), group.handoff_waiting(1)), (writer, handoff));
                        a.reduce(batch, 3, 0);
                        assert_eq!(a.under_pressure(), pressure);
                        a.return_unused(HIGH, 3);
                        let returned = pressure || writer || handoff;
                        assert_eq!(a.take_returned(), returned);
                        assert_eq!(group.buffer_bytes(), if returned { 1 } else { charged });
                        assert!(b.leave_group(4));
                        let mut next = owner_of(&group, 1, 0);
                        assert!(!a.has_group_waiters() && !group.waiting(1) && !group.handoff_waiting(1));
                        assert!(next.leave_group(5) && a.leave_group(5));
                        assert_eq!(group.buffer_bytes(), 0);
                    }
                }
            }
        }
    }

    #[test]
    fn a_share_can_grow_past_the_signed_limit_and_shrink_again() {
        // On 32 bits, a request for twice the 768 MiB already held at a limit of 2432 MiB.
        let unit = 1usize << (usize::BITS - 5);
        let (held, high) = (6 * unit, 19 * unit);
        let group = SharedBufferMemory::new(2, BufferMemory::resolve(high, None, None), 0).unwrap();
        let config = crate::EndpointConfig { max_buffer_bytes: held, ..Default::default() };
        let mut member = crate::test_support::make_endpoint(config, 3, 0);
        member.share_buffer_memory(&group, 0).unwrap();
        let base = member.buffer_bytes();
        member.set_embedding_charge(held - base);
        member.set_embedding_charge(3 * held - base);
        assert_eq!((member.buffer_share(), group.buffer_bytes()), (3 * held, 3 * held));
        member.set_embedding_charge(held - base);
        member.take_memory_returned();
        assert_eq!((member.buffer_share(), group.buffer_bytes()), (held, held));
        let packet = group.take_packet(2 * held).unwrap();
        member.take_over_packet(packet);
        assert_eq!(member.buffer_share(), 3 * held);
        assert!(member.leave_buffer_memory());
        assert_eq!(group.buffer_bytes(), 0);
    }

    #[test]
    fn attempted_growth_distinguishes_an_exact_fit_from_overflow() {
        let mut budget = Budget::new();
        let memory = BufferMemory { low: 0, pressure: usize::MAX, high: usize::MAX };
        budget.attempted_growth(usize::MAX - 1, 1, 1, memory);
        assert!(!budget.under_pressure());
        budget.attempted_growth(usize::MAX - 1, 2, 2, memory);
        assert!(budget.under_pressure());
    }

    #[test]
    fn a_share_can_use_the_last_octet_at_the_largest_limit() {
        let high = usize::MAX;
        let m = BufferMemory::resolve(high, None, None);
        let group = SharedBufferMemory::new(2, m, 0).unwrap();
        let mut b = owner_of(&group, 0, 0);
        assert!(b.take(high - 1, high));
        b.settle(high - 1, (0, high - 1), 1, |_| m);
        assert!(!b.take(2, high));
        assert!(!b.promise(2, high));
        assert!(b.promise(1, high));
        assert_eq!((b.share_bytes(), b.allocated(), group.buffer_bytes()), (high, high, high));
        assert!(!b.promise(2, high));
        assert_eq!(b.promised_bytes(), 1);
        b.shrink_promise_to(0);
        b.return_unused(high, 2);
        assert_eq!(group.buffer_bytes(), high - 1);
        assert!(b.leave_group(3));
        assert_eq!(group.buffer_bytes(), 0);
    }

    #[test]
    fn joining_counts_socket_reserves_even_at_the_largest_limit() {
        let high = usize::MAX;
        let m = BufferMemory::resolve(high, None, None);
        let group = SharedBufferMemory::new(2, m, 0).unwrap();
        let mut b = Budget::new();
        b.set_socket_reserve(1);
        b.open_socket();
        // A first segment may use the reserve. Joining needs room for both.
        assert!(b.take(high, high));
        b.settle(high, (0, high), 1, |_| m);
        assert_eq!(b.share(&group, 0, 2), Err(crate::Error::NoMemory));
        assert_eq!(group.buffer_bytes(), 0);
        b.reduce(b.reserved(), 3, m.low);
        b.share(&group, 0, 4).unwrap();
        assert_eq!((b.share_bytes(), group.buffer_bytes()), (high, high));
        assert!(b.leave_group(5));
        assert_eq!(group.buffer_bytes(), 0);
    }

    #[test]
    fn a_sole_owner_needs_room_for_its_open_connection_and_burst() {
        let cfg = crate::EndpointConfig::default();
        let segment = alloc::vec![7; usize::from(cfg.connection.mss)];
        let mut ep = crate::test_support::make_endpoint(cfg, 3, 0);
        let (local, remote) = crate::test_support::addresses(false, 40000);
        ep.connect(0, local, remote).unwrap();
        let taken = ep.take(8).unwrap();
        let charged = ep.buffer_bytes();
        let high = charged + ep.reserve_bytes() + 5;
        let group = SharedBufferMemory::new(1, BufferMemory::resolve(high, None, None), 0).unwrap();
        assert!(ep.fast_path_promise(6));
        assert_eq!(ep.share_buffer_memory(&group, 0), Err(crate::Error::NoMemory.into()));
        assert_eq!((group.connections(), group.buffer_bytes()), (0, 0));
        assert_eq!((ep.buffer_bytes(), ep.fast_path_promised()), (charged, 6));

        ep.fast_path_set_promise(5);
        ep.share_buffer_memory(&group, 0).unwrap();
        assert_eq!((group.connections(), group.buffer_bytes(), ep.buffer_room()), (1, charged, 0));
        assert_eq!(ep.fast_path_copy_rx_frame(&segment).as_slice(), segment);
        assert_eq!(group.buffer_bytes(), charged);
        ep.fast_path_end_burst(0, 5);
        assert_eq!(group.buffer_bytes(), charged + 5);
        ep.settle_embedding(taken, 2);
        assert_eq!((group.buffer_bytes(), ep.buffer_room()), (charged - 1, 6));
        ep.assert_charge_balanced(5, false);
        assert!(ep.leave_buffer_memory());
        assert_eq!((group.connections(), group.buffer_bytes()), (0, 0));
    }

    #[test]
    fn a_sole_owner_without_sockets_needs_only_its_arena_reserve() {
        let mut ep = crate::test_support::make_endpoint(Default::default(), 3, 0);
        let taken = ep.take_rest(true);
        let arena = ep.tx_pool.arena_mut();
        let mut chunks = Vec::new();
        while arena.table_doubling_reserve() == 0 {
            chunks.push(arena.insert(ntcp_buffer::TxChunk::heap(8)));
        }
        for chunk in chunks { arena.release_drop(chunk); }
        let table = arena.table_doubling_reserve();
        ep.settle(taken, 0, 0);
        assert_eq!(ep.reserve_bytes(), 0);
        let charged = ep.buffer_bytes();
        let group = SharedBufferMemory::new(1, BufferMemory::resolve(charged + table, None, None), 0).unwrap();
        ep.set_embedding_charge(1);
        assert_eq!(ep.share_buffer_memory(&group, 0), Err(crate::Error::NoMemory.into()));
        assert_eq!(group.buffer_bytes(), 0);
        ep.set_embedding_charge(0);
        ep.share_buffer_memory(&group, 0).unwrap();
        assert_eq!((group.buffer_bytes(), ep.buffer_room()), (charged, 0));
        ep.assert_charge_balanced(0, false);
    }

    #[test]
    fn a_sole_owner_refuses_overflow_in_either_reserve_on_entry() {
        let high = usize::MAX;
        let limits = BufferMemory::resolve(high, None, None);
        let group = SharedBufferMemory::new(1, limits, 0).unwrap();
        for table in [0, 1] {
            let mut b = Budget::new();
            b.set_socket_reserve(1);
            b.open_socket();
            let charged = high - b.reserved() - table;
            b.raise(charged + 1, 1, limits);
            assert_eq!(b.begin_share(&group, 0, 2, table), Err(crate::Error::NoMemory));
            assert_eq!((group.connections(), group.buffer_bytes()), (0, 0));
            b.reduce(1, 3, limits.low);
            b.begin_share(&group, 0, 4, table).unwrap();
            b.finish_share();
            assert_eq!((b.share_bytes(), group.buffer_bytes()), (0, charged));
            assert!(b.leave_group(5));
        }
    }

    #[test]
    fn a_sole_owner_settles_what_it_took_before_joining_once() {
        for used in [20, 5, 0] {
            let mut member = crate::test_support::make_endpoint(Default::default(), 3, 0);
            member.set_embedding_charge(10);
            let taken = member.take(20).unwrap();
            let small = SharedBufferMemory::new(1, BufferMemory::resolve(29, None, None), 0).unwrap();
            assert_eq!(member.share_buffer_memory(&small, 0), Err(crate::Error::NoMemory.into()));
            assert_eq!(small.buffer_bytes(), 0);
            let group = SharedBufferMemory::new(1, BufferMemory::resolve(30, None, None), 0).unwrap();
            member.share_buffer_memory(&group, 0).unwrap();
            assert_eq!((group.buffer_bytes(), member.buffer_room()), (30, 0));
            member.settle(taken, 0, used);
            assert_eq!((group.buffer_bytes(), member.buffer_room()), (10 + used, 20 - used));
            member.assert_charge_balanced(used, false);
            member.settle(crate::Taken::default(), used, 0);
            member.set_embedding_charge(0);
            assert_eq!((group.buffer_bytes(), member.buffer_room()), (0, 30));
        }
    }

    #[test]
    fn a_sole_owner_can_join_with_the_whole_limit_taken() {
        let high = usize::MAX;
        let config = crate::EndpointConfig { max_buffer_bytes: high, ..Default::default() };
        let mut member = crate::test_support::make_endpoint(config, 3, 0);
        let taken = member.take(high).unwrap();
        let group = SharedBufferMemory::new(1, BufferMemory::resolve(high, None, None), 0).unwrap();
        member.share_buffer_memory(&group, 0).unwrap();
        member.settle_embedding(taken, high);
        assert_eq!((member.buffer_bytes(), group.buffer_bytes()), (high, high));
        member.set_embedding_charge(0);
        assert_eq!((member.buffer_bytes(), group.buffer_bytes()), (0, 0));
    }

    #[test]
    fn a_sole_owner_batches_unused_room_without_publishing_later_takes() {
        let mut member = crate::test_support::make_endpoint(Default::default(), 3, 0);
        let taken = member.take(10).unwrap();
        let group = SharedBufferMemory::new(1, BufferMemory::resolve(100, None, None), 4).unwrap();
        member.share_buffer_memory(&group, 0).unwrap();
        member.settle_embedding(taken, 7);
        assert_eq!((member.buffer_bytes(), group.buffer_bytes()), (7, 10));
        let pending = member.take(50).unwrap();
        member.set_embedding_charge(6);
        assert_eq!(group.buffer_bytes(), 6);
        member.set_embedding_charge(10);
        assert_eq!(group.buffer_bytes(), 10);
        member.settle(pending, 0, 0);
        assert_eq!((member.buffer_bytes(), group.buffer_bytes()), (10, 10));
        assert!(member.leave_buffer_memory());
        assert_eq!(group.buffer_bytes(), 0);
    }

    #[test]
    fn a_sole_owner_batches_changes_larger_than_the_signed_limit() {
        let high = usize::MAX;
        let m = BufferMemory::resolve(high, None, None);
        let group = SharedBufferMemory::new(1, m, high).unwrap();
        let mut b = owner_of(&group, 0, 0);
        for (bytes, published) in [(high - 1, 0), (1, high)] {
            assert!(b.take(bytes, high));
            b.settle(bytes, (0, bytes), 1, |_| m);
            assert_eq!(group.buffer_bytes(), published);
        }
        b.reduce(high - 1, 2, m.low);
        assert_eq!(group.buffer_bytes(), high);
        b.reduce(1, 3, m.low);
        assert_eq!(group.buffer_bytes(), 0);
        assert!(b.leave_group(4));
    }

    #[test]
    fn owners_on_threads_never_hold_more_than_the_limit() {
        const HIGH: usize = 8 << 20;
        const RESERVE: usize = 4_700;
        // As many threads as members, more than two CPUs have.
        for (owners, steps) in [(2, 60_000), (8, 30_000)] {
            let m = BufferMemory::resolve(HIGH, None, None);
            let group = SharedBufferMemory::new(owners, m, SharedBufferMemory::DEFAULT_BATCH).unwrap();
            // What all of them hold, have promised and set aside, counted apart from the budgets: up once it is
            // granted, down before it can go back.
            let (held, refused, start) = (AtomicUsize::new(0), AtomicUsize::new(0), Barrier::new(owners));
            thread::scope(|scope| {
                for owner in 0..owners {
                    let (group, held, refused, start) = (&group, &held, &refused, &start);
                    scope.spawn(move || {
                        let mut b = owner_of(group, owner, RESERVE);
                        let more = |bytes: usize| {
                            let all = held.fetch_add(bytes, Ordering::SeqCst) + bytes;
                            assert!(all <= HIGH, "{all} octets held at a limit of {HIGH}");
                        };
                        let less = |bytes: usize| { held.fetch_sub(bytes, Ordering::SeqCst); };
                        let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ (owner as u64 + 1);
                        let mut next = move || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed as usize };
                        start.wait();
                        for step in 0..steps {
                            let (now, high) = (step as u64, b.ordinary_high(HIGH));
                            match next() % 16 {
                                0..=6 => {
                                    let bytes = next() % 65_536 + 1;
                                    if b.take(bytes, high) {
                                        more(bytes);
                                        b.settle(bytes, (0, bytes), now, |b| b.ordinary_memory(m));
                                    } else {
                                        refused.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                7..=10 if b.charged() != 0 => {
                                    let bytes = (next() % 65_536 + 1).min(b.charged());
                                    less(bytes);
                                    b.reduce(bytes, now, 0);
                                }
                                11 => {
                                    let burst = next() % 163_840;
                                    if b.promise(burst, high) {
                                        more(burst);
                                        let used = b.take_promised(next() % (burst + 1));
                                        b.settle(used, (0, used), now, |b| b.ordinary_memory(m));
                                        less(b.promised_bytes());
                                        b.shrink_promise_to(0);
                                    }
                                }
                                12 => {
                                    let aside = b.open_reserve_delta();
                                    b.reach(b.allocated() + aside, high, false);
                                    if b.allocated() + aside <= high {
                                        b.open_socket();
                                        more(aside);
                                    }
                                }
                                13 if b.sockets_local() != 0 => {
                                    less(b.reserved() - b.reserve_for(b.sockets_local() - 1));
                                    b.end_reserve();
                                    b.close_socket();
                                }
                                14 if next() % 64 == 0 => {
                                    // It leaves with all it has, and joins again with nothing.
                                    less(b.charged() + b.reserved());
                                    assert!(b.leave_group(now));
                                    b = owner_of(group, owner, RESERVE);
                                }
                                _ => b.return_unused(high, now),
                            }
                        }
                        less(b.charged() + b.reserved());
                        assert!(b.leave_group(steps as u64));
                    });
                }
            });
            assert!(refused.into_inner() != 0, "the limit was never reached");
            assert_eq!((held.into_inner(), group.buffer_bytes(), group.connections()), (0, 0, 0));
            assert_eq!(group.group.reserved.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn one_owner_can_use_more_than_seven_eighths_while_the_others_sleep() {
        const HIGH: usize = 8 << 20;
        let m = BufferMemory { low: HIGH / 2, pressure: HIGH, high: HIGH };
        let group = SharedBufferMemory::new(8, m, SharedBufferMemory::DEFAULT_BATCH).unwrap();
        let mut owners: Vec<_> = (0..8).map(|owner| owner_of(&group, owner, 0)).collect();
        for b in &mut owners {
            assert!(b.take(1, HIGH));
        }
        let more = HIGH / 8 * 7;
        assert!(owners[0].take(more, HIGH) && owners[0].charged() == more + 1);
        assert!(!owners[0].take(HIGH / 8, HIGH) && group.buffer_bytes() <= HIGH);
    }

    #[test]
    fn two_owners_that_want_the_last_room_get_it_once() {
        const ROUNDS: usize = 50_000;
        let m = BufferMemory { low: 1, pressure: 1_000, high: 1_000 };
        let group = SharedBufferMemory::new(2, m, 1).unwrap();
        let (turn, got) = (AtomicUsize::new(0), AtomicUsize::new(0));
        // Both leave this at nearly the same instant, which a barrier's wake-ups don't.
        let meet = |until: usize| {
            turn.fetch_add(1, Ordering::SeqCst);
            let mut spins = 0;
            while turn.load(Ordering::SeqCst) < until {
                spins += 1;
                if spins % 10_000 == 0 { thread::yield_now(); } else { core::hint::spin_loop(); }
            }
        };
        thread::scope(|scope| {
            for owner in 0..2 {
                let (group, meet, got) = (&group, &meet, &got);
                scope.spawn(move || {
                    let mut b = owner_of(group, owner, 0);
                    for round in 0..ROUNDS {
                        meet(6 * round + 2);
                        let mine = b.take(600, 1_000);
                        got.fetch_add(usize::from(mine), Ordering::SeqCst);
                        meet(6 * round + 4);
                        assert_eq!(got.load(Ordering::SeqCst), round + 1, "round {round}");
                        if mine {
                            b.reduce(600, 1, 0);
                        }
                        b.return_unused(1_000, 1);
                        meet(6 * round + 6);
                    }
                });
            }
        });
    }

    #[test]
    fn two_bursts_find_room_for_one() {
        let m = BufferMemory { low: 1, pressure: 1_000, high: 1_000 };
        let group = SharedBufferMemory::new(2, m, 1).unwrap();
        let (mut a, mut b) = (owner_of(&group, 0, 0), owner_of(&group, 1, 0));
        assert!(a.promise(600, 1_000) && !b.promise(600, 1_000) && b.promise(400, 1_000));
        // All of both bursts comes, and is within what they were promised.
        for (owner, bytes) in [(&mut a, 600), (&mut b, 400)] {
            let taken = owner.take_promised(bytes);
            owner.settle(taken, (0, bytes), 1, |b| b.ordinary_memory(m));
            assert_eq!((taken, owner.charged(), owner.promised_bytes()), (bytes, bytes, 0));
        }
        assert_eq!(group.buffer_bytes(), 1_000);
        // A burst that brings nothing leaves its room to the other.
        a.reduce(600, 1, 0);
        assert!(a.promise(600, 1_000) && !b.promise(600, 1_000));
        a.shrink_promise_to(0);
        a.return_unused(1_000, 1);
        assert!(b.promise(600, 1_000));
    }
}
