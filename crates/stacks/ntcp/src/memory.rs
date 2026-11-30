// An endpoint's buffer memory: the bytes it charges for connection storage
// against `EndpointConfig::max_buffer_bytes`, and the memory pressure state
// Linux keeps for TCP against tcp_mem (`__sk_mem_raise_allocated`,
// `__sk_mem_reduce_allocated`).
use crate::Instant;
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

/// An endpoint's buffer memory thresholds in bytes, Linux's tcp_mem
/// (`net.ipv4.tcp_mem`, in pages there): `low` (tcp_mem[0]), `pressure`
/// (tcp_mem[1]) and `high` (tcp_mem[2], the hard cap,
/// `EndpointConfig::max_buffer_bytes`). Pressure begins once the charge
/// exceeds `pressure` and ends once it is at most `low`.
/// `EndpointConfig::buffer_memory` resolves them. Displays as
/// `"low pressure high"`, as the sysctl prints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BufferMemory {
    pub low: usize,
    pub pressure: usize,
    pub high: usize,
}

impl BufferMemory {
    // ⌊high·2/3⌋ and ⌊high/2⌋: Linux's tcp_init_mem ratios, tcp_mem[1] =
    // limit and tcp_mem[0] = ¾·limit under tcp_mem[2] = 1½·limit.
    pub(crate) fn resolve(high: usize, pressure: Option<usize>, low: Option<usize>) -> Self {
        Self {
            low: low.unwrap_or(high / 2),
            // ⌊2·high/3⌋ without overflow.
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

/// An endpoint's buffer memory, after Linux's sockstat and MIB counters
/// (`Endpoint::memory_counters`). The counts are cumulative from the
/// endpoint's creation and never reset.
///
/// For a member of shared buffer memory (`Endpoint::share_buffer_memory`)
/// `memory_pressure`, `memory_pressures` and `memory_pressure_us` are the
/// group's, as Linux keeps one tcp_memory_pressure for every CPU: the same
/// in every member while it is one, so a sum over members counts each
/// pressure once per member, and an endpoint's own counts from before it
/// joined show again only once it leaves. The other fields are the
/// member's own and sum over members.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryCounters {
    /// The bytes charged now against `max_buffer_bytes`
    /// (`Endpoint::buffer_bytes`): /proc/net/sockstat's TCP `mem`, in
    /// bytes where Linux counts pages. As there, it includes the receive
    /// memory each connection keeps charged for its next data (Linux's
    /// sk_forward_alloc), at most 4096 bytes per connection.
    pub buffer_bytes: usize,
    /// Whether the endpoint is under memory pressure now
    /// (`Endpoint::memory_pressure`): Linux's tcp_memory_pressure.
    pub memory_pressure: bool,
    /// Entries into memory pressure: Linux's TCPMemoryPressures.
    pub memory_pressures: u64,
    /// Microseconds spent under memory pressure, the current pressure
    /// included up to the endpoint's clock. Linux's
    /// TCPMemoryPressuresChrono counts milliseconds, and only once a
    /// pressure ends.
    pub memory_pressure_us: u64,
    /// Writes that took fewer bytes than offered, or none, because memory
    /// was refused, not because the send buffer was full
    /// (`Endpoint::memory_throttled_writes`): Linux's tcp_sendmsg waiting in
    /// sk_stream_wait_memory, which no MIB counts.
    pub memory_throttled_writes: u64,
    /// Opens refused because the cap or the allocator refused their
    /// storage: connects (Connection(NoMemory)), and SYNs and Fast Open
    /// children dropped for it, which also count in `listen_drops`. Linux
    /// has no MIB for this.
    pub memory_refused_opens: u64,
    /// Send storage growths refused by the cap, by memory pressure or by
    /// the allocator at write (send ring and ledgers, shared spans). Linux's
    /// __sk_mem_raise_allocated suppressing an allocation, which no MIB
    /// counts. Received data, charged as it is held, counts none.
    pub memory_refused_growths: u64,
    /// SACK splits of a RACK ledger entry refused: once send usage passed
    /// twice the send limit plus 128 KiB (Linux's tcp_fragment counting
    /// TCPWqueueTooBig), or when the entries the writes allocated ran out
    /// (where Linux's tcp_fragment fails to allocate, which no MIB
    /// counts). The entry stays whole, and the SACK block yields no
    /// inference about it until a block or the cumulative ACK covers all
    /// of it.
    pub ledger_split_refusals: u64,
    /// Receive queue prunes started, Linux's PruneCalled
    /// (tcp_prune_queue): a segment with new bytes found its connection's
    /// receive memory past the limit (the held frames' truesize, each with
    /// its 192 B entry, over the window at the payload-to-truesize ratio:
    /// see `ConnectionConfig::receive_capacity`) or the budget without
    /// room for its frame.
    pub prune_called: u64,
    /// Prunes that neither collapsing nor dropping out-of-order data
    /// brought within the limit, Linux's RcvPruned. The segment is then
    /// refused (`rcv_queue_drops`, `ofo_drops`), unless it is in order and
    /// nothing unread is queued: that one is taken past the limit, as
    /// Linux's sk_forced_mem_schedule takes it.
    pub rcv_pruned: u64,
    /// Prunes that dropped out-of-order frames, from the highest down
    /// (each a DropReason::TcpOfoQueuePrune), and reset the SACK state:
    /// RFC 2018 section 8 reneging, Linux's OfoPruned
    /// (tcp_prune_ofo_queue). The peer retransmits that data.
    pub ofo_pruned: u64,
    /// Received frames freed by copying them, with their neighbours, into
    /// heap frames of at most 4 KiB whose truesize is near their length,
    /// Linux's TCPRcvCollapsed (tcp_collapse).
    pub rcv_collapsed: u64,
    /// In-order segments refused for memory while unread data was queued,
    /// Linux's TCPRcvQDrop: each a DropReason::ProtoMem, answered at once
    /// by an ACK offering a zero window that moves no edge (Linux's
    /// ICSK_ACK_NOMEM).
    pub rcv_queue_drops: u64,
    /// Out-of-order segments refused for memory, Linux's TCPOFODrop: each
    /// a DropReason::ProtoMem, with no ACK (tcp_data_queue_ofo).
    pub ofo_drops: u64,
}

// What a connection's receive memory rules did since the Endpoint last
// took them (`Connection::receive_events`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReceiveMemoryEvents {
    pub rcv_pruned: u64,
    pub ofo_pruned: u64,
    pub rcv_collapsed: u64,
    pub rcv_queue_drops: u64,
    pub ofo_drops: u64,
    // Out-of-order frames dropped (DropReason::TcpOfoQueuePrune), and
    // their bytes.
    pub pruned_frames: u64,
    pub pruned_bytes: u64,
    // Input checks only this counter until a prune. Put it last to share
    // the cache line of the following Connection::last_discovery tag.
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

/// One budget of buffer memory for a group of endpoints, each driven on its
/// own thread: Linux's tcp_memory_allocated, tcp_memory_pressure and
/// tcp_sockets_allocated, which every CPU's sockets share
/// (`Endpoint::share_buffer_memory`). The cap and the pressure thresholds
/// are the group's, and so is pressure: one member's charge can put every
/// member under pressure, and the end of pressure wakes every member's
/// waiting writers.
///
/// Each member charges through a local reserve and publishes it to the
/// group's counter only once it reaches `batch` bytes either way, as
/// sk_memory_allocated_add and _sub do with the per-CPU
/// per_cpu_fw_alloc against net.core.mem_pcpu_rsv
/// (SK_MEMORY_PCPU_RESERVE, 1 MiB with 4 KiB pages: `DEFAULT_BATCH`). A
/// member reads the group's counter plus its own reserve, so the group's
/// charge it sees may lag the true sum by at most (members - 1) × batch,
/// and the cap may be passed by as much, as in Linux. Clones name the same
/// group.
#[derive(Clone)]
pub struct SharedBufferMemory {
    group: Arc<Group>,
}

struct Group {
    // Published bytes: the sum over members of what each charged less its
    // unpublished reserve.
    allocated: AtomicUsize,
    // The thresholds: fixed, or the sum of what each present member's
    // configuration resolves (`summed`).
    low: AtomicUsize,
    pressure: AtomicUsize,
    high: AtomicUsize,
    summed: bool,
    batch: usize,
    // Live connections of every member (tcp_sockets_allocated), for the
    // fair share under pressure.
    sockets: AtomicUsize,
    // 0 outside pressure, else its start + 1 in the members' clock; the
    // group's entries into pressure and ticks of the pressures that ended.
    pressure_since: AtomicU64,
    pressures: AtomicU64,
    pressure_ticks: AtomicU64,
    // Bumped whenever memory comes back to the group, a member's reserve
    // published downward or the end of pressure, so that members whose
    // writers wait for memory wake them (`Endpoint::poll_shared_memory`).
    returns: AtomicU64,
    owners: Box<[Owner]>,
}

struct Owner {
    taken: AtomicBool,
    // The member has writers waiting for memory: another member that
    // returns memory wakes it (`SharedBufferMemory::waiting`).
    waiting: AtomicBool,
}

impl SharedBufferMemory {
    /// Linux's default net.core.mem_pcpu_rsv, SK_MEMORY_PCPU_RESERVE: 256
    /// pages of 4 KiB.
    pub const DEFAULT_BATCH: usize = 1 << 20;

    /// A group of `owners` members (numbered from 0). With `memory` its
    /// thresholds are fixed (low < pressure ≤ high); without, they are the
    /// sums of the thresholds each present member's `EndpointConfig`
    /// resolves (`EndpointConfig::buffer_memory`), as members join and
    /// leave. `batch` is at least 1.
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
        list.try_reserve_exact(owners)
            .map_err(|_| crate::Error::NoMemory)?;
        list.resize_with(owners, || Owner {
            taken: AtomicBool::new(false),
            waiting: AtomicBool::new(false),
        });
        let memory = memory.unwrap_or(BufferMemory {
            low: 0,
            pressure: 0,
            high: 0,
        });
        Ok(Self {
            group: Arc::new(Group {
                allocated: AtomicUsize::new(0),
                low: AtomicUsize::new(memory.low),
                pressure: AtomicUsize::new(memory.pressure),
                high: AtomicUsize::new(memory.high),
                summed: memory.high == 0,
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

    /// The bytes the members have published (each member's charge less
    /// its reserve of at most `batch`).
    pub fn buffer_bytes(&self) -> usize {
        self.group.allocated.load(Ordering::Relaxed)
    }

    /// The group's thresholds now.
    pub fn buffer_memory(&self) -> BufferMemory {
        self.group.memory()
    }

    /// Whether the group is under memory pressure.
    pub fn memory_pressure(&self) -> bool {
        self.group.pressure_since.load(Ordering::Relaxed) != 0
    }

    /// The members' live connections.
    pub fn connections(&self) -> usize {
        self.group.sockets.load(Ordering::Relaxed)
    }

    /// Whether member `owner` has writers waiting for memory, which a
    /// member that returned memory (`Endpoint::take_memory_returned`)
    /// should wake by having it drive. Read after the return.
    pub fn waiting(&self, owner: usize) -> bool {
        self.group
            .owners
            .get(owner)
            .is_some_and(|o| o.waiting.load(Ordering::SeqCst))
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

    // Returns that a member must look at.
    fn returned(&self) {
        self.returns.fetch_add(1, Ordering::SeqCst);
    }

    fn enter(&self, now: Instant) {
        if self
            .pressure_since
            .compare_exchange(
                0,
                now.saturating_add(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            self.pressures.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Whether this call ended pressure.
    fn leave(&self, now: Instant) -> bool {
        if self.pressure_since.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let since = self.pressure_since.swap(0, Ordering::Relaxed);
        if since == 0 {
            return false;
        }
        self.pressure_ticks
            .fetch_add(now.saturating_sub(since - 1), Ordering::Relaxed);
        self.returned();
        true
    }
}

// An endpoint's membership of a group.
struct Share {
    group: Arc<Group>,
    owner: usize,
    // Charged and not yet published: as per_cpu_fw_alloc, within
    // (-batch, batch).
    reserve: isize,
    // Fixed group limits, or this member's contribution to summed limits.
    limits: BufferMemory,
    // Only summed limits on a group with other owners can change under us.
    changing_limits: bool,
    // The group's `returns` this member last looked at, and whether it
    // returned memory itself since `take_returned`.
    seen: u64,
    returned: bool,
    // The owner's `waiting` flag as last stored.
    waiting: bool,
}

// The bytes an endpoint has charged and its pressure state, its own or its
// group's (`share`). Its own thresholds are the configuration's, resolved
// at each change.
pub(crate) struct Budget {
    charged: usize,
    // Live connections.
    sockets: usize,
    // Other owners can publish charges and open or close sockets.
    shared_counts: bool,
    // When the current pressure began (Linux keeps it in
    // tcp_memory_pressure), entries into pressure, and the caller ticks of
    // the pressures that ended: the endpoint's own, unless it shares.
    pressure_since: Option<Instant>,
    pressures: u64,
    pressure_ticks: u64,
    share: Option<Share>,
}

impl Budget {
    pub(crate) fn new() -> Self {
        Self {
            charged: 0,
            sockets: 0,
            shared_counts: false,
            pressure_since: None,
            pressures: 0,
            pressure_ticks: 0,
            share: None,
        }
    }

    // Join `shared` as member `owner`, publishing all this endpoint
    // charged and holds open; `own` is its configuration's thresholds.
    pub(crate) fn share(
        &mut self,
        shared: &SharedBufferMemory,
        owner: usize,
        own: BufferMemory,
        now: Instant,
    ) -> Result<(), crate::Error> {
        let group = &shared.group;
        if self.share.is_some()
            || group
                .owners
                .get(owner)
                .is_none_or(|o| o.taken.swap(true, Ordering::Acquire))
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
        group.sockets.fetch_add(self.sockets, Ordering::Relaxed);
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
        // Only this member can change a single-owner group's pressure.
        // Keep its local state as well, for the per-packet pressure checks.
        self.pressure_since = if self.shared_counts {
            None
        } else {
            group.pressure_since.load(Ordering::Relaxed).checked_sub(1)
        };
        let memory = self.memory(own);
        self.raise(0, now, memory);
        Ok(())
    }

    pub(crate) fn charged(&self) -> usize {
        self.charged
    }

    // The thresholds in force: the group's, or `own`.
    pub(crate) fn memory(&self, own: BufferMemory) -> BufferMemory {
        match &self.share {
            Some(share) if share.changing_limits => share.group.memory(),
            Some(share) => share.limits,
            None => own,
        }
    }

    // The hard cap in force: the group's, or `own`.
    pub(crate) fn high(&self, own: usize) -> usize {
        match &self.share {
            Some(share) if share.changing_limits => share.group.high.load(Ordering::Relaxed),
            Some(share) => share.limits.high,
            None => own,
        }
    }

    // The bytes charged against the thresholds: the group's as this member
    // sees it (published plus its own reserve), or its own.
    pub(crate) fn allocated(&self) -> usize {
        if !self.shared_counts {
            return self.charged;
        }
        let share = self.share.as_ref().unwrap();
        share
            .group
            .allocated
            .load(Ordering::Relaxed)
            .saturating_add_signed(share.reserve)
    }

    // Outside pressure, any socket may grow up to tcp_mem[0], regardless
    // of its fair share. Only a sole owner knows that room locally.
    #[inline]
    pub(crate) fn local_low_room(&self, own_low: impl FnOnce() -> usize) -> usize {
        if self.shared_counts {
            return 0;
        }
        let low = self.share.as_ref().map_or_else(own_low, |share| share.limits.low);
        low.saturating_sub(self.charged)
    }

    // Live connections counted for the fair share: the group's, or its own.
    pub(crate) fn sockets(&self) -> usize {
        if self.shared_counts {
            self.share
                .as_ref()
                .unwrap()
                .group
                .sockets
                .load(Ordering::Relaxed)
        } else {
            self.sockets
        }
    }

    pub(crate) fn open_socket(&mut self) {
        self.sockets += 1;
        if let Some(share) = &self.share {
            share.group.sockets.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn close_socket(&mut self) {
        self.sockets -= 1;
        if let Some(share) = &self.share {
            share.group.sockets.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn under_pressure(&self) -> bool {
        if self.shared_counts {
            self.share
                .as_ref()
                .unwrap()
                .group
                .pressure_since
                .load(Ordering::Relaxed)
                != 0
        } else {
            self.pressure_since.is_some()
        }
    }

    // Charge `bytes` more at `now`: as __sk_mem_raise_allocated, pressure
    // begins above `memory.pressure` and ends at or below `memory.low`.
    pub(crate) fn raise(&mut self, bytes: usize, now: Instant, memory: BufferMemory) {
        self.charged += bytes;
        if let Some(share) = &mut self.share {
            // sk_memory_allocated_add.
            share.reserve += bytes as isize;
            if share.reserve >= share.group.batch as isize {
                share
                    .group
                    .allocated
                    .fetch_add(share.reserve as usize, Ordering::Relaxed);
                share.reserve = 0;
            }
        }
        let allocated = self.allocated();
        if allocated > memory.pressure {
            self.enter(now);
        } else if (self.shared_counts || self.pressure_since.is_some()) && allocated <= memory.low {
            self.leave(now);
        }
    }

    // Return `bytes` at `now`: as __sk_mem_reduce_allocated, pressure ends
    // once the charge falls to `memory.low`.
    pub(crate) fn reduce(&mut self, bytes: usize, now: Instant, own_low: usize) {
        self.charged -= bytes;
        if let Some(share) = &mut self.share {
            // sk_memory_allocated_sub: a reserve this far below zero goes
            // back to the group, whose other members' writers may now fit.
            share.reserve -= bytes as isize;
            if share.reserve <= -(share.group.batch as isize) {
                share
                    .group
                    .allocated
                    .fetch_sub(share.reserve.unsigned_abs(), Ordering::Relaxed);
                share.reserve = 0;
                share.group.returned();
                share.returned = true;
            }
        }
        // With a single writer our local pressure flag is authoritative.
        // A return outside pressure has already done all its accounting.
        if !self.shared_counts && self.pressure_since.is_none() {
            return;
        }
        let low = match &self.share {
            Some(share) if share.changing_limits => share.group.low.load(Ordering::Relaxed),
            Some(share) => share.limits.low,
            None => own_low,
        };
        if self.allocated() <= low {
            self.leave(now);
        }
    }

    // An allocation tried would have brought the charge to `total`: past
    // `memory.pressure` it enters pressure whether or not it is refused, as
    // __sk_mem_raise_allocated adds before it checks.
    pub(crate) fn attempted(&mut self, total: usize, now: Instant, memory: BufferMemory) {
        if total > memory.pressure {
            self.enter(now);
        }
    }

    fn enter(&mut self, now: Instant) {
        if let Some(share) = &self.share {
            if !self.shared_counts {
                if self.pressure_since.is_some() {
                    return;
                }
                self.pressure_since = Some(now);
            }
            share.group.enter(now);
        } else if self.pressure_since.is_none() {
            self.pressure_since = Some(now);
            self.pressures += 1;
        }
    }

    fn leave(&mut self, now: Instant) {
        if let Some(share) = &mut self.share {
            if !self.shared_counts && self.pressure_since.take().is_none() {
                return;
            }
            share.returned |= share.group.leave(now);
        } else if let Some(since) = self.pressure_since.take() {
            self.pressure_ticks += now.saturating_sub(since);
        }
    }

    // Entries into pressure, and the caller ticks spent in it up to `now`,
    // the current pressure included: the group's for a member, the same in
    // every member.
    pub(crate) fn pressure_totals(&self, now: Instant) -> (u64, u64) {
        let (pressures, ticks, since) = match &self.share {
            Some(share) => {
                let group = &share.group;
                let since = group.pressure_since.load(Ordering::Relaxed);
                (
                    group.pressures.load(Ordering::Relaxed),
                    group.pressure_ticks.load(Ordering::Relaxed),
                    since.checked_sub(1),
                )
            }
            None => (self.pressures, self.pressure_ticks, self.pressure_since),
        };
        (
            pressures,
            ticks + since.map_or(0, |since| now.saturating_sub(since)),
        )
    }

    // Whether memory came back to the group since the last call, from any
    // member: its waiting writers should look again. False alone.
    #[inline]
    pub(crate) fn poll_returns(&mut self) -> bool {
        let Some(share) = &mut self.share else {
            return false;
        };
        let returns = share.group.returns.load(Ordering::SeqCst);
        if returns == share.seen {
            return false;
        }
        share.seen = returns;
        true
    }

    // Whether this member returned memory to its group since the last
    // call.
    #[inline]
    pub(crate) fn take_returned(&mut self) -> bool {
        self.share
            .as_mut()
            .is_some_and(|share| core::mem::take(&mut share.returned))
    }

    // Whether this member has writers waiting for memory. Set, it is
    // followed by a look at the group's returns (`poll_returns`): a member
    // that returns memory bumps them before it reads the flag, so one of
    // the two sees the other.
    pub(crate) fn set_waiting(&mut self, waiting: bool) {
        if let Some(share) = &mut self.share
            && share.waiting != waiting
        {
            share.waiting = waiting;
            share.group.owners[share.owner]
                .waiting
                .store(waiting, Ordering::SeqCst);
        }
    }

    pub(crate) fn has_group_waiters(&self) -> bool {
        self.share.as_ref().is_some_and(|share| {
            if self.shared_counts {
                share
                    .group
                    .owners
                    .iter()
                    .any(|o| o.waiting.load(Ordering::Relaxed))
            } else {
                share.waiting
            }
        })
    }
}

impl Budget {
    // Leave the group at `now`, if a member (`Endpoint::leave_buffer_memory`,
    // and as the endpoint drops): its reserve is published, so the group's
    // counter holds its whole charge, and then the charge, its connections
    // and its thresholds go out of the group. Pressure ends if what the
    // group holds is now at most its low threshold, as
    // __sk_mem_reduce_allocated checks after a return, and the return bumps
    // the group's `returns` for the waiting members to look again. The
    // endpoint keeps its charge and connections on a budget of its own,
    // outside pressure until its next change. Whether it was a member.
    pub(crate) fn leave_group(&mut self, now: Instant) -> bool {
        let Some(share) = self.share.take() else {
            return false;
        };
        let group = &share.group;
        // The reserve published (proto_memory_pcpu_drain) and the whole
        // charge returned, in one step: what this member published goes.
        let published = self.charged.checked_add_signed(-share.reserve).unwrap();
        group.allocated.fetch_sub(published, Ordering::Relaxed);
        group.sockets.fetch_sub(self.sockets, Ordering::Relaxed);
        self.shared_counts = false;
        self.pressure_since = None;
        if group.summed {
            let own = share.limits;
            group.low.fetch_sub(own.low, Ordering::Relaxed);
            group.pressure.fetch_sub(own.pressure, Ordering::Relaxed);
            group.high.fetch_sub(own.high, Ordering::Relaxed);
        }
        let owner = &group.owners[share.owner];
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

    #[test]
    fn share_and_budget_sizes_stay_compact() {
        assert_eq!(
            core::mem::size_of::<Share>(),
            core::mem::size_of::<Option<Share>>()
        );
        assert!(core::mem::size_of::<Share>() <= 8 * core::mem::size_of::<usize>());
        assert!(core::mem::size_of::<Budget>() <= 16 * core::mem::size_of::<usize>());
    }

    #[test]
    fn sole_owner_fast_path_and_reduce_thresholds() {
        for fixed in [
            Some(BufferMemory {
                low: 200,
                pressure: 400,
                high: 600,
            }),
            None,
        ] {
            let own = BufferMemory {
                low: 300,
                pressure: 500,
                high: 900,
            };
            let expected = fixed.unwrap_or(own);
            let shared = SharedBufferMemory::new(1, fixed, 64).unwrap();
            let mut budget = Budget::new();

            budget.open_socket();
            budget.raise(150, 1, own);
            assert_eq!(budget.allocated(), 150);
            assert_eq!(budget.sockets(), 1);

            budget.share(&shared, 0, own, 2).unwrap();
            assert!(!budget.shared_counts);
            assert!(!budget.share.as_ref().unwrap().changing_limits);
            assert_eq!(budget.memory(own), expected);
            assert_eq!(budget.high(own.high), expected.high);
            assert_eq!(budget.allocated(), budget.charged());
            assert_eq!(budget.sockets(), 1);

            // Cross pressure, then reduce step-by-step past `expected.low`.
            budget.open_socket();
            budget.raise(400, 10, expected);
            assert_eq!(budget.allocated(), budget.charged());
            assert_eq!(budget.allocated(), 550);
            assert_eq!(budget.sockets(), 2);
            assert!(budget.under_pressure());

            // Pass a bogus own_low to prove shared fixed/sole limits are used.
            let above_low = 550 - (expected.low + 1);
            budget.reduce(above_low, 20, usize::MAX);
            assert_eq!(budget.allocated(), budget.charged());
            assert!(budget.under_pressure());

            budget.reduce(1, 30, 0);
            assert_eq!(budget.allocated(), budget.charged());
            assert_eq!(budget.allocated(), expected.low);
            assert!(!budget.under_pressure());

            budget.close_socket();
            assert_eq!(budget.sockets(), 1);
            assert!(budget.leave_group(40));
            assert!(!budget.shared_counts);
            assert_eq!(shared.buffer_bytes(), 0);
            assert_eq!(shared.connections(), 0);

            // Unshared budget falls back to `own_low`.
            budget.raise(400, 50, own);
            assert!(budget.under_pressure());
            budget.reduce(budget.charged() - own.low, 60, own.low);
            assert!(!budget.under_pressure());
        }
    }

    #[test]
    fn two_thread_owner_handoff_and_shared_group_quiescence() {
        for summed in [false, true] {
            let fixed = (!summed).then_some(BufferMemory {
                low: 400,
                pressure: 800,
                high: 1600,
            });
            let shared = SharedBufferMemory::new(2, fixed, 128).unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let published_state = Arc::new(Mutex::new([(0usize, 0isize, 0usize); 2]));

            // Phase 1: two concurrent members operate on owners 0 and 1,
            // synchronize at quiescence points, and verify accounting invariants.
            thread::scope(|scope| {
                for tid in 0..2usize {
                    let shared = shared.clone();
                    let barrier = barrier.clone();
                    let published_state = published_state.clone();
                    scope.spawn(move || {
                        let own = BufferMemory {
                            low: 200 + tid * 100,
                            pressure: 400 + tid * 100,
                            high: 800 + tid * 200,
                        };
                        let mut budget = Budget::new();
                        budget.open_socket();
                        budget.raise(50 + tid * 20, 1, own);
                        budget.share(&shared, tid, own, 2).unwrap();
                        assert!(budget.shared_counts);
                        assert_eq!(budget.share.as_ref().unwrap().changing_limits, summed);

                        let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ (tid as u64 + 1);
                        let mut next = || {
                            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                            seed
                        };

                        for round in 0..16u64 {
                            for step in 0..64u64 {
                                let now = round * 100 + step + 10;
                                match next() % 4 {
                                    0 => {
                                        let bytes = (next() % 200) as usize + 1;
                                        let mem = budget.memory(own);
                                        budget.raise(bytes, now, mem);
                                    }
                                    1 => {
                                        if budget.charged() > 0 {
                                            let bytes =
                                                ((next() % 200) as usize + 1).min(budget.charged());
                                            budget.reduce(bytes, now, own.low);
                                        }
                                    }
                                    2 => {
                                        budget.open_socket();
                                    }
                                    _ => {
                                        if budget.sockets > 0 {
                                            budget.close_socket();
                                        }
                                    }
                                }
                            }

                            // Quiescence check across both threads.
                            barrier.wait();
                            {
                                let reserve = budget.share.as_ref().unwrap().reserve;
                                published_state.lock().unwrap()[tid] =
                                    (budget.charged(), reserve, budget.sockets);
                            }
                            barrier.wait();
                            if tid == 0 {
                                let state = *published_state.lock().unwrap();
                                let sum_published: usize = state
                                    .iter()
                                    .map(|&(charged, reserve, _)| {
                                        charged.checked_add_signed(-reserve).unwrap()
                                    })
                                    .sum();
                                let sum_sockets: usize =
                                    state.iter().map(|&(_, _, socks)| socks).sum();
                                assert_eq!(sum_published, shared.buffer_bytes());
                                assert_eq!(sum_sockets, shared.connections());
                                if summed {
                                    assert_eq!(
                                        shared.buffer_memory(),
                                        BufferMemory {
                                            low: 500,
                                            pressure: 900,
                                            high: 1800,
                                        }
                                    );
                                } else {
                                    assert_eq!(shared.buffer_memory(), fixed.unwrap());
                                }
                            }
                            barrier.wait();
                        }

                        assert!(budget.leave_group(10_000));
                        assert!(!budget.shared_counts);
                    });
                }
            });

            assert_eq!(shared.buffer_bytes(), 0);
            assert_eq!(shared.connections(), 0);
            if summed {
                assert_eq!(
                    shared.buffer_memory(),
                    BufferMemory {
                        low: 0,
                        pressure: 0,
                        high: 0,
                    }
                );
            }
        }

        // Phase 2: two threads directly contend on and hand off owner slot 0
        // through `taken` (Acquire/Release) with no external synchronization,
        // exercising the sole-owner fast path.
        for summed in [false, true] {
            let fixed = (!summed).then_some(BufferMemory {
                low: 256,
                pressure: 512,
                high: 1024,
            });
            let shared = SharedBufferMemory::new(1, fixed, 64).unwrap();
            const ROUNDS: usize = 200;

            thread::scope(|scope| {
                for tid in 0..2usize {
                    let shared = shared.clone();
                    scope.spawn(move || {
                        let own = BufferMemory {
                            low: 128 + tid * 64,
                            pressure: 384 + tid * 64,
                            high: 768 + tid * 128,
                        };
                        for round in 0..ROUNDS {
                            let now = (round * 4 + tid) as u64;
                            let mut budget = Budget::new();
                            budget.open_socket();
                            let initial = 30 + tid * 17;
                            budget.raise(initial, now, own);
                            // Acquire exclusive ownership of slot 0 solely via `taken`.
                            while budget.share(&shared, 0, own, now).is_err() {
                                thread::yield_now();
                            }
                            assert!(!budget.shared_counts);
                            assert_eq!(budget.allocated(), budget.charged());
                            assert_eq!(shared.buffer_bytes(), initial);
                            assert_eq!(budget.sockets(), 1);
                            assert_eq!(shared.connections(), 1);
                            if summed {
                                assert_eq!(shared.buffer_memory(), own);
                                assert_eq!(budget.memory(own), own);
                            } else {
                                assert_eq!(budget.memory(own), fixed.unwrap());
                            }

                            let mem = budget.memory(own);
                            budget.raise(450, now + 1, mem);
                            assert_eq!(budget.allocated(), budget.charged());
                            budget.reduce(400, now + 2, own.low);
                            assert_eq!(budget.allocated(), budget.charged());
                            budget.close_socket();
                            assert_eq!(budget.sockets(), 0);
                            assert_eq!(shared.connections(), 0);

                            assert!(budget.leave_group(now + 3));
                        }
                    });
                }
            });

            assert_eq!(shared.buffer_bytes(), 0);
            assert_eq!(shared.connections(), 0);
            if summed {
                assert_eq!(
                    shared.buffer_memory(),
                    BufferMemory {
                        low: 0,
                        pressure: 0,
                        high: 0,
                    }
                );
            }
        }
    }
}
