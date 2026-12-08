// The owner's timer wheel, after Linux's kernel/time/timer.c (4.8 and
// later): levels of `slots` buckets each, level n eight times coarser than
// level n-1 (LVL_CLK_SHIFT 3), no cascading. A timer is filed once, in the
// level its remaining time selects, at that level's granularity rounded up,
// so it is never early and at most one granule of its level late: under
// 8/(slots-1) of the time it had left when it was filed. The next expiry is
// the earliest occupied bucket, kept from the occupancy bitmaps, not a
// minimum over the timers.
//
// Timers are intrusive: each owner of a timer keeps a `TimerLink` in its own
// storage and reaches it through `TimerLinks`, so the wheel holds only the
// bucket heads (fixed by its geometry) and nothing per timer.
//
// Re-arming is lazy, as Linux's __mod_timer and icsk_pending are: a timer
// moved later stays in its bucket, and when that bucket expires its owner
// finds the exact deadline still ahead and files it again, once. The wheel's
// next expiry is therefore never later than any armed timer's bucket, and
// may be earlier than every exact deadline by one such postponed timer.
//
// Time is the caller's: nothing here reads a clock. Every instant is the
// `now` the caller passes, in its caller units.
use alloc::vec::Vec;
use core::cell::Cell;

pub(crate) const NONE: u32 = u32::MAX;
// Linux's LVL_CLK_SHIFT: each level's granule is eight of the one below.
const LEVEL_SHIFT: u32 = 3;

/// The geometry of an owner's timer wheel (`EndpointConfig::timer_wheel`).
/// Every preset has a level 0 of one microsecond, fine enough to pace
/// packets and to wake for the next timestamp tick, and Linux's 64 buckets
/// per level above it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TimerWheel {
    /// The same geometry as `Internet`, kept as its own name so that a
    /// configuration records which deployment it was chosen for.
    Datacenter,
    /// Linux's geometry, 64 buckets per level, 13 levels: a timer is late
    /// by under 12.7% of the time it had left (a 200 ms RTO by under
    /// 4.1 ms, a 40 ms delayed ACK by under 4.1 ms), covering 50.1 days.
    #[default]
    Internet,
    /// `tick_ns` rounded up to a power of two of caller units, `slots` a
    /// power of two from 64 to 4096, `levels` from 1 to 16.
    Custom {
        tick_ns: u64,
        slots: u16,
        levels: u8,
    },
}

/// A resolved `TimerWheel`, in caller units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerWheelGeometry {
    /// Level 0's granule, a power of two of caller units.
    pub tick: u64,
    pub slots: u16,
    pub levels: u8,
    /// The longest delay a timer can be filed for: (slots - 1) times the
    /// last level's granule.
    pub coverage: u64,
}

impl TimerWheel {
    /// The geometry in a timebase of `units_per_second` caller units.
    /// InvalidArgument for a custom geometry out of range.
    pub fn geometry(self, units_per_second: u64) -> Result<TimerWheelGeometry, crate::Error> {
        let (tick_ns, slots, levels) = match self {
            Self::Datacenter | Self::Internet => (1_000, 64, 13),
            Self::Custom {
                tick_ns,
                slots,
                levels,
            } => (tick_ns, slots, levels),
        };
        if tick_ns == 0
            || !slots.is_power_of_two()
            || !(64..=4096).contains(&slots)
            || !(1..=16).contains(&levels)
            || !matches!(units_per_second, 1_000_000 | 1_000_000_000)
        {
            return Err(crate::Error::InvalidArgument);
        }
        let units = (u128::from(tick_ns) * u128::from(units_per_second)).div_ceil(1_000_000_000);
        let tick = u64::try_from(units)
            .ok()
            .and_then(u64::checked_next_power_of_two)
            .ok_or(crate::Error::InvalidArgument)?;
        let span = u128::from(slots - 1) << (LEVEL_SHIFT * u32::from(levels - 1));
        Ok(TimerWheelGeometry {
            tick,
            slots,
            levels,
            coverage: u64::try_from(span * u128::from(tick)).unwrap_or(u64::MAX),
        })
    }
}

impl TimerWheelGeometry {
    /// The most a timer filed `delay` caller units ahead can be late: the
    /// granule of the level its delay selects (strictly less than this).
    pub fn lateness_bound(&self, delay: u64) -> u64 {
        let delay = delay.div_ceil(self.tick);
        let level = level_of(delay, u64::from(self.slots), u32::from(self.levels));
        sat_shl(self.tick, LEVEL_SHIFT * level)
    }
}

// The level for `delta` ticks ahead: level n holds deltas from
// (slots - 1) << 3(n - 1) up to (slots - 1) << 3n (Linux's LVL_START).
fn level_of(delta: u64, slots: u64, levels: u32) -> u32 {
    if delta < slots - 1 {
        return 0;
    }
    ((63 - (delta / (slots - 1)).leading_zeros()) / LEVEL_SHIFT + 1).min(levels - 1)
}

#[inline]
fn sat_shl(value: u64, shift: u32) -> u64 {
    if shift >= 64 || value > u64::MAX >> shift {
        u64::MAX
    } else {
        value << shift
    }
}

/// A timer's place in the wheel, kept by whoever owns the timer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TimerLink {
    previous: u32,
    next: u32,
    bucket: u32,
}

impl TimerLink {
    pub(crate) const UNLINKED: Self = Self {
        previous: NONE,
        next: NONE,
        bucket: NONE,
    };

    pub(crate) fn linked(&self) -> bool {
        self.bucket != NONE
    }
}

/// The storage of the timers a wheel files: the link of timer `id`.
pub(crate) trait TimerLinks {
    fn timer(&mut self, id: u32) -> &mut TimerLink;
}

pub(crate) struct Wheel {
    tick_shift: u32,
    slot_bits: u32,
    levels: u32,
    // Every bucket expiring at or before this tick has run.
    clk: u64,
    // The first timer of each bucket, level by level, then the due list:
    // timers filed at or before `clk`, due at the next run.
    heads: Vec<u32>,
    // One bit per bucket: whether it holds a timer.
    occupied: Vec<u64>,
    // The earliest exact deadline filed in the due list since it was last
    // empty (caller units).
    due_min: u64,
    // The earliest occupied bucket's expiry tick and the bucket (Linux's
    // next_expiry), found again from the bitmaps when `stale`.
    next: Cell<u64>,
    next_bucket: Cell<u32>,
    stale: Cell<bool>,
}

impl Wheel {
    pub(crate) fn new(geometry: TimerWheelGeometry) -> Result<Self, ()> {
        let slot_bits = geometry.slots.trailing_zeros();
        let levels = u32::from(geometry.levels);
        let buckets = ((levels as usize) << slot_bits) + 1;
        let mut heads = Vec::new();
        heads.try_reserve_exact(buckets).map_err(|_| ())?;
        heads.resize(buckets, NONE);
        let mut occupied = Vec::new();
        let words = (levels as usize) << (slot_bits - 6);
        occupied.try_reserve_exact(words).map_err(|_| ())?;
        occupied.resize(words, 0);
        Ok(Self {
            tick_shift: geometry.tick.trailing_zeros(),
            slot_bits,
            levels,
            clk: 0,
            heads,
            occupied,
            due_min: u64::MAX,
            next: Cell::new(u64::MAX),
            next_bucket: Cell::new(NONE),
            stale: Cell::new(false),
        })
    }

    fn mask(&self) -> u64 {
        (1 << self.slot_bits) - 1
    }

    #[inline]
    fn due_list(&self) -> u32 {
        self.levels << self.slot_bits
    }

    // The tick a deadline is due at, rounded up: never before it.
    fn ticks(&self, deadline: u64) -> u64 {
        (deadline >> self.tick_shift) + u64::from(deadline & ((1 << self.tick_shift) - 1) != 0)
    }

    // The bucket a deadline is filed in now, and its expiry tick.
    fn place(&self, deadline: u64) -> (u32, u64) {
        let t = self.ticks(deadline);
        if t <= self.clk {
            return (self.due_list(), self.clk);
        }
        let level = level_of(t - self.clk, 1 << self.slot_bits, self.levels);
        let shift = LEVEL_SHIFT * level;
        let c = self.clk >> shift;
        // Beyond the last level only its farthest bucket, a lower bound
        // filed again when it expires; configuration keeps every timer of
        // the endpoint within reach.
        let position = (t >> shift)
            .saturating_add(u64::from(t & ((1 << shift) - 1) != 0))
            .min(c.saturating_add(1 << self.slot_bits));
        (
            (level << self.slot_bits) | (position & self.mask()) as u32,
            sat_shl(position, shift),
        )
    }

    // The expiry tick of a level bucket: the next time after `clk` that its
    // level reaches its position.
    fn bucket_expiry(&self, bucket: u32) -> u64 {
        let level = bucket >> self.slot_bits;
        let position = u64::from(bucket) & self.mask();
        let shift = LEVEL_SHIFT * level;
        let c = self.clk >> shift;
        let ahead = position.wrapping_sub(c.wrapping_add(1)) & self.mask();
        sat_shl(c.saturating_add(1).saturating_add(ahead), shift)
    }

    // When the timer in `bucket` runs, in caller units.
    fn expiry_units(&self, bucket: u32) -> u64 {
        if bucket == self.due_list() {
            return sat_shl(self.clk, self.tick_shift);
        }
        sat_shl(self.bucket_expiry(bucket), self.tick_shift)
    }

    fn link(
        &mut self,
        links: &mut impl TimerLinks,
        id: u32,
        bucket: u32,
        deadline: u64,
        expiry: u64,
    ) {
        let head = core::mem::replace(&mut self.heads[bucket as usize], id);
        *links.timer(id) = TimerLink {
            previous: NONE,
            next: head,
            bucket,
        };
        if head != NONE {
            links.timer(head).previous = id;
        }
        if bucket == self.due_list() {
            self.due_min = self.due_min.min(deadline);
            return;
        }
        self.occupied[(bucket >> 6) as usize] |= 1 << (bucket & 63);
        if expiry < self.next.get() {
            self.next.set(expiry);
            self.next_bucket.set(bucket);
            self.stale.set(false);
        }
    }

    fn unlink(&mut self, links: &mut impl TimerLinks, id: u32) {
        let link = core::mem::replace(links.timer(id), TimerLink::UNLINKED);
        if link.previous == NONE {
            self.heads[link.bucket as usize] = link.next;
        } else {
            links.timer(link.previous).next = link.next;
        }
        if link.next != NONE {
            links.timer(link.next).previous = link.previous;
        }
        if self.heads[link.bucket as usize] != NONE {
            return;
        }
        if link.bucket == self.due_list() {
            self.due_min = u64::MAX;
            return;
        }
        self.occupied[(link.bucket >> 6) as usize] &= !(1 << (link.bucket & 63));
        if link.bucket == self.next_bucket.get() {
            self.stale.set(true);
        }
    }

    /// Arm timer `id` for `deadline`. A timer already filed to run at or
    /// before it stays where it is (Linux's lazy re-arm): when its bucket
    /// expires its owner files it again. A timer moved earlier is filed now.
    pub(crate) fn arm(&mut self, links: &mut impl TimerLinks, id: u32, deadline: u64) {
        let bucket = links.timer(id).bucket;
        if bucket != NONE && self.expiry_units(bucket) <= deadline {
            if bucket == self.due_list() {
                self.due_min = self.due_min.min(deadline);
            }
            return;
        }
        let (to, expiry) = self.place(deadline);
        if bucket == to {
            return;
        }
        if bucket != NONE {
            self.unlink(links, id);
        }
        self.link(links, id, to, deadline, expiry);
    }

    /// Take timer `id` out of the wheel, if it is in it: the owner's
    /// storage of the timer is about to go.
    pub(crate) fn cancel(&mut self, links: &mut impl TimerLinks, id: u32) {
        if links.timer(id).linked() {
            self.unlink(links, id);
        }
    }

    // The earliest occupied bucket of `level`: its expiry tick and index.
    fn earliest(&self, level: u32) -> Option<(u64, u32)> {
        let words = 1usize << (self.slot_bits - 6);
        let base = level as usize * words;
        let shift = LEVEL_SHIFT * level;
        let c = self.clk >> shift;
        let start = (c.wrapping_add(1) & self.mask()) as usize;
        let (first, bit) = (start / 64, start % 64);
        for i in 0..=words {
            let word = (first + i) % words;
            let mut bits = self.occupied[base + word];
            if i == 0 {
                bits &= !0 << bit;
            } else if i == words {
                bits &= (1u64 << bit).wrapping_sub(1);
            }
            if bits != 0 {
                let position = (word * 64 + bits.trailing_zeros() as usize) as u64;
                let ahead = position.wrapping_sub(start as u64) & self.mask();
                let expiry = sat_shl(c.saturating_add(1).saturating_add(ahead), shift);
                return Some((expiry, (level << self.slot_bits) | position as u32));
            }
        }
        None
    }

    // The earliest occupied bucket: its expiry tick and index.
    #[inline]
    fn first_bucket(&self) -> Option<(u64, u32)> {
        if self.stale.get() {
            let found = (0..self.levels)
                .filter_map(|level| self.earliest(level))
                .min_by_key(|&(expiry, _)| expiry);
            let (expiry, bucket) = found.unwrap_or((u64::MAX, NONE));
            self.next.set(expiry);
            self.next_bucket.set(bucket);
            self.stale.set(false);
        }
        (self.next_bucket.get() != NONE).then(|| (self.next.get(), self.next_bucket.get()))
    }

    /// When the wheel's owner must next run: the due list's earliest
    /// deadline, else the earliest bucket's expiry, in caller units. Never
    /// after an armed timer's bucket; earlier than every exact deadline only
    /// by a timer re-armed later and not yet filed again.
    pub(crate) fn next_expiry(&self) -> Option<u64> {
        if self.heads[self.due_list() as usize] != NONE {
            return Some(self.due_min);
        }
        self.first_bucket()
            .map(|(expiry, _)| sat_shl(expiry, self.tick_shift))
    }

    /// A timer to run at `now`: the first of the due list, else the first of
    /// the earliest bucket expired by `now`, with the bucket's expiry in
    /// caller units. It stays filed: its owner either ends it (`cancel`) or,
    /// its exact deadline still ahead, files it again (`arm`), which lands
    /// after `now`, so a run files each timer again at most once.
    pub(crate) fn due(&mut self, now: u64) -> Option<(u32, u64)> {
        let due = self.heads[self.due_list() as usize];
        if due != NONE {
            return Some((due, self.due_min));
        }
        let (expiry, bucket) = self.first_bucket()?;
        if sat_shl(expiry, self.tick_shift) > now {
            return None;
        }
        // Every earlier bucket is empty: time moves to this one, so a timer
        // filed again is placed against it.
        self.clk = self.clk.max(expiry - 1);
        Some((
            self.heads[bucket as usize],
            sat_shl(expiry, self.tick_shift),
        ))
    }

    /// Whether `due(now)` finds nothing: no timer in the due list, and no
    /// bucket expired by `now`.
    #[inline]
    pub(crate) fn idle(&self, now: u64) -> bool {
        self.heads[self.due_list() as usize] == NONE
            && self
                .first_bucket()
                .is_none_or(|(expiry, _)| sat_shl(expiry, self.tick_shift) > now)
    }

    /// Nothing more is due at `now` (`due` returned None): every bucket up
    /// to it has run, and timers filed from now on are placed against it.
    #[inline]
    pub(crate) fn finish(&mut self, now: u64) {
        debug_assert!(self.heads[self.due_list() as usize] == NONE);
        debug_assert!(
            self.first_bucket()
                .is_none_or(|(expiry, _)| sat_shl(expiry, self.tick_shift) > now)
        );
        self.clk = self.clk.max(now >> self.tick_shift);
    }

    /// Move time to `now` while no bucket is due by then (Linux's
    /// forward_timer_base), so timers armed now are placed against it.
    pub(crate) fn forward(&mut self, now: u64) {
        let t = now >> self.tick_shift;
        if t > self.clk
            && self.heads[self.due_list() as usize] == NONE
            && self.first_bucket().is_none_or(|(expiry, _)| expiry > t)
        {
            self.clk = t;
        }
    }

    /// When the bucket of timer `id` runs (caller units), if it is filed.
    #[cfg(test)]
    pub(crate) fn filed(&self, link: &TimerLink) -> Option<u64> {
        link.linked().then(|| self.expiry_units(link.bucket))
    }

    /// The tick time stands at, every bucket up to it having run.
    #[cfg(test)]
    pub(crate) fn clock(&self) -> u64 {
        sat_shl(self.clk, self.tick_shift)
    }

    // Every bucket's chain links both ways, holds only timers filed in it,
    // and its occupancy bit says so; `ids` are every filed timer; the cached
    // next expiry is the earliest bucket's.
    #[cfg(test)]
    pub(crate) fn check(&self, links: &mut impl TimerLinks, ids: impl Iterator<Item = u32>) {
        let mut chained = 0usize;
        for (bucket, &head) in self.heads.iter().enumerate() {
            let mut previous = NONE;
            let mut id = head;
            while id != NONE {
                let link = *links.timer(id);
                assert_eq!(link.bucket as usize, bucket);
                assert_eq!(link.previous, previous);
                previous = id;
                id = link.next;
                chained += 1;
            }
            if bucket < self.due_list() as usize {
                let bit = self.occupied[bucket >> 6] >> (bucket & 63) & 1;
                assert_eq!(bit == 1, head != NONE, "bucket {bucket}");
            }
        }
        let mut filed = 0usize;
        for id in ids {
            assert!(links.timer(id).linked(), "timer {id} lost");
            filed += 1;
        }
        assert_eq!(chained, filed);
        let earliest = (0..self.levels)
            .filter_map(|level| self.earliest(level))
            .map(|(expiry, _)| expiry)
            .min();
        assert_eq!(self.first_bucket().map(|(expiry, _)| expiry), earliest);
    }
}

#[derive(Clone, Copy)]
struct SocketTimerSlot {
    deadline: Option<u64>,
    bucket_start: u64,
    prev: u32,
    next: u32,
    bucket: u32,
}

impl SocketTimerSlot {
    const EMPTY: Self = Self {
        deadline: None,
        bucket_start: u64::MAX,
        prev: NONE,
        next: NONE,
        bucket: NONE,
    };
}

// Hierarchical bitmap timer wheel for live connection sockets.
//
// Uses the same 1 us-base, 8x-per-level bitmap geometry as `Wheel`, but files
// each socket at the FLOOR of its bucket's start time (`bucket_start <= deadline`)
// alongside its exact `Option<u64>` deadline:
// - O(1) lazy re-arm: moving a deadline later (`d >= bucket_start`) writes only
//   `slots[id].deadline = Some(d)` without unlinking, relinking, or touching bitmaps.
// - O(1) lazy cancel: clearing a deadline writes only `slots[id].deadline = None`;
//   dead entries are dropped when their bucket expires or when the slot is reclaimed.
// - Exact `first()` / `due_by(now)`: never fires early or late (preserving exact
//   sub-millisecond LAN TLP/RTO/delayed-ACK precision and `u64::MAX` deadlines).
pub(crate) struct SocketWheel {
    tick_shift: u32,
    slot_bits: u32,
    levels: u32,
    clk: u64,
    heads: Vec<u32>,
    occupied: Vec<u64>,
    slots: Vec<SocketTimerSlot>,
    armed_count: u32,
    level_mask: u16,
    due_min: Cell<u64>,
    next: Cell<u64>,
    next_bucket: Cell<u32>,
    stale: Cell<bool>,
    first_valid: Cell<bool>,
    first_deadline: Cell<u64>,
    first_slot: Cell<u32>,
}

impl SocketWheel {
    pub(crate) fn new(capacity: usize, geometry: TimerWheelGeometry) -> Result<Self, ()> {
        let slot_bits = geometry.slots.trailing_zeros();
        let levels = u32::from(geometry.levels);
        let buckets = ((levels as usize) << slot_bits) + 1;
        let mut heads = Vec::new();
        heads.try_reserve_exact(buckets).map_err(|_| ())?;
        heads.resize(buckets, NONE);
        let mut occupied = Vec::new();
        let words = (levels as usize) << (slot_bits - 6);
        occupied.try_reserve_exact(words).map_err(|_| ())?;
        occupied.resize(words, 0);
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity).map_err(|_| ())?;
        slots.resize(capacity, SocketTimerSlot::EMPTY);
        Ok(Self {
            tick_shift: geometry.tick.trailing_zeros(),
            slot_bits,
            levels,
            clk: 0,
            heads,
            occupied,
            slots,
            armed_count: 0,
            level_mask: 0,
            due_min: Cell::new(u64::MAX),
            next: Cell::new(u64::MAX),
            next_bucket: Cell::new(NONE),
            stale: Cell::new(false),
            first_valid: Cell::new(true),
            first_deadline: Cell::new(u64::MAX),
            first_slot: Cell::new(NONE),
        })
    }

    #[inline(always)]
    fn mask(&self) -> u64 {
        (1 << self.slot_bits) - 1
    }

    #[inline(always)]
    fn due_list(&self) -> u32 {
        self.levels << self.slot_bits
    }

    #[inline(always)]
    fn clear_level_mask_if_empty(&mut self, level: u32) {
        if self.slot_bits == 6 {
            if self.occupied[level as usize] == 0 {
                self.level_mask &= !(1u16 << level);
            }
            return;
        }
        let words = 1usize << (self.slot_bits - 6);
        let base = level as usize * words;
        if self.occupied[base..base + words].iter().all(|&w| w == 0) {
            self.level_mask &= !(1u16 << level);
        }
    }

    #[inline(never)]
    fn update_first_cache(&self, id: u32, deadline: Option<u64>) {
        if self.armed_count == 0 {
            self.first_valid.set(true);
            self.first_deadline.set(u64::MAX);
            self.first_slot.set(NONE);
            return;
        }
        if let Some(d) = deadline {
            if self.armed_count == 1 {
                self.first_valid.set(true);
                self.first_deadline.set(d);
                self.first_slot.set(id);
                return;
            }
            if self.first_valid.get() {
                let cur_d = self.first_deadline.get();
                let cur_s = self.first_slot.get();
                if id == cur_s {
                    if d <= cur_d {
                        self.first_deadline.set(d);
                    } else {
                        self.first_valid.set(false);
                    }
                } else if d < cur_d || (d == cur_d && id < cur_s) {
                    self.first_deadline.set(d);
                    self.first_slot.set(id);
                }
            }
        } else if self.first_valid.get() && self.first_slot.get() == id {
            self.first_valid.set(false);
        }
    }

    /// Arm, lazily re-arm, or lazily cancel socket `index`'s deadline.
    /// Specialize the hot lazy rearm on an already-armed sole timer in an
    /// ordinary linked bucket so it updates the slot and first cache directly
    /// without register spills or out-of-line cache helpers.
    #[inline(always)]
    pub(crate) fn set(&mut self, index: usize, deadline: Option<u64>) {
        let due_list = self.due_list();
        let slot = &mut self.slots[index];
        let prev = slot.deadline;
        if prev == deadline {
            return;
        }
        if prev.is_some()
            && let Some(d) = deadline
            && self.armed_count == 1
            && slot.bucket != NONE
            && slot.bucket != due_list
            && slot.bucket_start <= d
        {
            slot.deadline = Some(d);
            self.first_valid.set(true);
            self.first_deadline.set(d);
            self.first_slot.set(index as u32);
            return;
        }
        self.set_changed(index, deadline);
    }

    #[inline(never)]
    fn set_changed(&mut self, index: usize, deadline: Option<u64>) {
        let due_list = self.due_list();
        let tick_shift = self.tick_shift;
        let clk = self.clk;
        let slot = &mut self.slots[index];
        let prev = slot.deadline;
        slot.deadline = deadline;
        let bucket = slot.bucket;
        let bucket_start = slot.bucket_start;
        match (prev.is_some(), deadline.is_some()) {
            (false, true) => self.armed_count += 1,
            (true, false) => self.armed_count -= 1,
            _ => {}
        }
        self.update_first_cache(index as u32, deadline);
        let Some(d) = deadline else {
            return;
        };
        if bucket != NONE {
            if bucket == due_list {
                if (d >> tick_shift) <= clk {
                    if d < self.due_min.get() {
                        self.due_min.set(d);
                    }
                    return;
                }
            } else if bucket_start <= d {
                return;
            }
        }
        self.refile_slot(index as u32, d);
    }

    /// Eagerly unlink a reclaimed socket slot so closed entries do not linger.
    #[inline]
    pub(crate) fn reclaim(&mut self, index: usize) {
        if self.slots[index].deadline.take().is_some() {
            self.armed_count -= 1;
            self.update_first_cache(index as u32, None);
        }
        if self.slots[index].bucket != NONE {
            self.unlink_slot(index as u32);
        }
    }

    #[inline(never)]
    fn refile_slot(&mut self, id: u32, d: u64) {
        if self.slots[id as usize].bucket != NONE {
            self.unlink_slot(id);
        }
        self.place_and_link(id, d);
    }

    fn place_and_link(&mut self, id: u32, d: u64) {
        let t = d >> self.tick_shift;
        if t <= self.clk {
            self.link_due(id, d);
            return;
        }
        let delta = t - self.clk;
        let level = level_of(delta, 1 << self.slot_bits, self.levels);
        let shift = LEVEL_SHIFT * level;
        let c = self.clk >> shift;
        let position = (t >> shift).min(c.saturating_add(1 << self.slot_bits));
        let start_tick = sat_shl(position, shift);
        let start_units = sat_shl(start_tick, self.tick_shift);
        let bucket = (level << self.slot_bits) | (position & self.mask()) as u32;
        debug_assert!(start_tick > self.clk && start_units <= d);
        self.link_bucket(id, bucket, start_units);
        self.occupied[(bucket >> 6) as usize] |= 1u64 << (bucket & 63);
        self.level_mask |= 1u16 << level;
        if start_tick < self.next.get() {
            self.next.set(start_tick);
            self.next_bucket.set(bucket);
            self.stale.set(false);
        }
    }

    #[inline]
    fn link_due(&mut self, id: u32, d: u64) {
        let due = self.due_list();
        self.link_bucket(id, due, 0);
        if d < self.due_min.get() {
            self.due_min.set(d);
        }
    }

    #[inline]
    fn link_bucket(&mut self, id: u32, bucket: u32, bucket_start: u64) {
        let head = core::mem::replace(&mut self.heads[bucket as usize], id);
        let slot = &mut self.slots[id as usize];
        slot.prev = NONE;
        slot.next = head;
        slot.bucket = bucket;
        slot.bucket_start = bucket_start;
        if head != NONE {
            self.slots[head as usize].prev = id;
        }
    }

    #[inline]
    fn unlink_slot(&mut self, id: u32) {
        let slot = self.slots[id as usize];
        let bucket = slot.bucket;
        if slot.prev == NONE {
            self.heads[bucket as usize] = slot.next;
        } else {
            self.slots[slot.prev as usize].next = slot.next;
        }
        if slot.next != NONE {
            self.slots[slot.next as usize].prev = slot.prev;
        }
        let s = &mut self.slots[id as usize];
        s.prev = NONE;
        s.next = NONE;
        s.bucket = NONE;
        s.bucket_start = u64::MAX;
        if self.heads[bucket as usize] != NONE {
            return;
        }
        if bucket == self.due_list() {
            self.due_min.set(u64::MAX);
            return;
        }
        let word = (bucket >> 6) as usize;
        self.occupied[word] &= !(1u64 << (bucket & 63));
        if self.occupied[word] == 0 {
            self.clear_level_mask_if_empty(bucket >> self.slot_bits);
        }
        if bucket == self.next_bucket.get() {
            self.stale.set(true);
        }
    }

    fn earliest(&self, level: u32) -> Option<(u64, u32)> {
        let words = 1usize << (self.slot_bits - 6);
        let base = level as usize * words;
        let shift = LEVEL_SHIFT * level;
        let c = self.clk >> shift;
        let start = (c.wrapping_add(1) & self.mask()) as usize;
        let (first, bit) = (start / 64, start % 64);
        for i in 0..=words {
            let word = (first + i) % words;
            let mut bits = self.occupied[base + word];
            if i == 0 {
                bits &= !0 << bit;
            } else if i == words {
                bits &= (1u64 << bit).wrapping_sub(1);
            }
            if bits != 0 {
                let position = (word * 64 + bits.trailing_zeros() as usize) as u64;
                let ahead = position.wrapping_sub(start as u64) & self.mask();
                let start_tick = sat_shl(c.saturating_add(1).saturating_add(ahead), shift);
                return Some((start_tick, (level << self.slot_bits) | position as u32));
            }
        }
        None
    }

    #[inline]
    fn first_bucket(&self) -> Option<(u64, u32)> {
        if self.stale.get() {
            let mut found: Option<(u64, u32)> = None;
            let mut mask = self.level_mask;
            while mask != 0 {
                let level = mask.trailing_zeros();
                mask &= mask - 1;
                if let Some(cand) = self.earliest(level)
                    && found.is_none_or(|best| cand.0 < best.0)
                {
                    found = Some(cand);
                }
            }
            let (start_tick, bucket) = found.unwrap_or((u64::MAX, NONE));
            self.next.set(start_tick);
            self.next_bucket.set(bucket);
            self.stale.set(false);
        }
        (self.next_bucket.get() != NONE).then(|| (self.next.get(), self.next_bucket.get()))
    }

    /// Conservative O(1) lower bound on all armed socket deadlines.
    #[inline(always)]
    pub(crate) fn earliest_possible(&self) -> u64 {
        if self.first_valid.get() {
            return self.first_deadline.get();
        }
        let wheel_min = if !self.stale.get() {
            let n = self.next.get();
            if n == u64::MAX {
                u64::MAX
            } else {
                sat_shl(n, self.tick_shift)
            }
        } else {
            self.first_bucket()
                .map_or(u64::MAX, |(tick, _)| sat_shl(tick, self.tick_shift))
        };
        self.due_min.get().min(wheel_min)
    }

    /// Advance the wheel clock while no bucket is due by `now`.
    #[inline]
    pub(crate) fn forward(&mut self, now: u64) {
        let t = now >> self.tick_shift;
        if t > self.clk
            && self.heads[self.due_list() as usize] == NONE
            && self.first_bucket().is_none_or(|(tick, _)| tick > t)
        {
            self.clk = t;
        }
    }

    fn scan_level_for_min(&self, level: u32, best: &mut Option<(u64, usize)>) {
        let words = 1usize << (self.slot_bits - 6);
        let base = level as usize * words;
        let shift = LEVEL_SHIFT * level;
        let c = self.clk >> shift;
        let start = (c.wrapping_add(1) & self.mask()) as usize;
        let (first, bit) = (start / 64, start % 64);
        for i in 0..=words {
            let word = (first + i) % words;
            let mut bits = self.occupied[base + word];
            if i == 0 {
                bits &= !0 << bit;
            } else if i == words {
                bits &= (1u64 << bit).wrapping_sub(1);
            }
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let position = (word * 64 + tz) as u64;
                let ahead = position.wrapping_sub(start as u64) & self.mask();
                let start_tick = sat_shl(c.saturating_add(1).saturating_add(ahead), shift);
                let start_units = sat_shl(start_tick, self.tick_shift);
                if let Some((best_d, _)) = *best
                    && start_units > best_d
                {
                    return;
                }
                let bucket = (level << self.slot_bits) | position as u32;
                let mut id = self.heads[bucket as usize];
                while id != NONE {
                    let s = self.slots[id as usize];
                    if let Some(d) = s.deadline {
                        let cand = (d, id as usize);
                        *best = Some(best.map_or(cand, |b| b.min(cand)));
                    }
                    id = s.next;
                }
            }
        }
    }

    /// Exact earliest live `(deadline, slot)` across all armed sockets.
    ///
    /// O(1) cached field load on the common path (always hit on 1-flow postpones
    /// and N-flow non-winner updates); lazily rescans only occupied wheel levels
    /// via `level_mask` after the current winner moves later or cancels.
    #[inline(always)]
    pub(crate) fn first(&self) -> Option<(u64, usize)> {
        if !self.first_valid.get() {
            self.recompute_first();
        }
        let slot = self.first_slot.get();
        if slot == NONE {
            None
        } else {
            Some((self.first_deadline.get(), slot as usize))
        }
    }

    #[inline(never)]
    fn recompute_first(&self) {
        let mut best: Option<(u64, usize)> = None;
        let mut id = self.heads[self.due_list() as usize];
        while id != NONE {
            let s = self.slots[id as usize];
            if let Some(d) = s.deadline {
                let cand = (d, id as usize);
                best = Some(best.map_or(cand, |b| b.min(cand)));
            }
            id = s.next;
        }
        let mut mask = self.level_mask;
        while mask != 0 {
            let level = mask.trailing_zeros();
            mask &= mask - 1;
            self.scan_level_for_min(level, &mut best);
        }
        match best {
            Some((d, slot)) => {
                self.first_deadline.set(d);
                self.first_slot.set(slot as u32);
            }
            None => {
                self.first_deadline.set(u64::MAX);
                self.first_slot.set(NONE);
            }
        }
        self.first_valid.set(true);
    }

    /// Drain buckets expired by `now`, re-file postponed timers, drop lazy-cancelled
    /// timers, and peek the exact earliest live `(deadline, slot)` with `deadline <= now`.
    pub(crate) fn due_by(&mut self, now: u64) -> Option<(u64, usize)> {
        if now < self.earliest_possible() {
            return None;
        }
        let mut refile_head = NONE;
        while let Some((start_tick, bucket)) = self.first_bucket() {
            if sat_shl(start_tick, self.tick_shift) > now {
                break;
            }
            let mut id = core::mem::replace(&mut self.heads[bucket as usize], NONE);
            let word = (bucket >> 6) as usize;
            self.occupied[word] &= !(1u64 << (bucket & 63));
            if self.occupied[word] == 0 {
                self.clear_level_mask_if_empty(bucket >> self.slot_bits);
            }
            self.stale.set(true);
            while id != NONE {
                let next = self.slots[id as usize].next;
                match self.slots[id as usize].deadline {
                    None => {
                        let s = &mut self.slots[id as usize];
                        s.prev = NONE;
                        s.next = NONE;
                        s.bucket = NONE;
                        s.bucket_start = u64::MAX;
                    }
                    Some(d) if d <= now => {
                        self.link_due(id, d);
                    }
                    Some(_) => {
                        let s = &mut self.slots[id as usize];
                        s.prev = NONE;
                        s.next = refile_head;
                        s.bucket = NONE;
                        s.bucket_start = u64::MAX;
                        refile_head = id;
                    }
                }
                id = next;
            }
        }
        self.clk = self.clk.max(now >> self.tick_shift);
        while refile_head != NONE {
            let id = refile_head;
            refile_head = self.slots[id as usize].next;
            let d = self.slots[id as usize].deadline.unwrap();
            self.place_and_link(id, d);
        }
        let mut best: Option<(u64, usize)> = None;
        let mut new_due_min = u64::MAX;
        let mut id = self.heads[self.due_list() as usize];
        while id != NONE {
            let next = self.slots[id as usize].next;
            match self.slots[id as usize].deadline {
                None => {
                    self.unlink_slot(id);
                }
                Some(d) if d > now && (d >> self.tick_shift) > self.clk => {
                    self.unlink_slot(id);
                    self.place_and_link(id, d);
                }
                Some(d) => {
                    new_due_min = new_due_min.min(d);
                    if d <= now {
                        let cand = (d, id as usize);
                        best = Some(best.map_or(cand, |b| b.min(cand)));
                    }
                }
            }
            id = next;
        }
        self.due_min.set(new_due_min);
        if let Some((d, slot)) = best {
            self.first_deadline.set(d);
            self.first_slot.set(slot as u32);
            self.first_valid.set(true);
        } else if self.stale.get() {
            let _ = self.first_bucket();
        }
        best
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::{collections::BTreeMap, vec, vec::Vec};

    struct Links(Vec<TimerLink>);
    impl TimerLinks for Links {
        fn timer(&mut self, id: u32) -> &mut TimerLink {
            &mut self.0[id as usize]
        }
    }

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x % n.max(1)
        }
    }

    fn geometries() -> [TimerWheelGeometry; 4] {
        [
            TimerWheel::Custom {
                tick_ns: 1_000,
                slots: 256,
                levels: 12,
            }
            .geometry(1_000_000)
            .unwrap(),
            TimerWheel::Internet.geometry(1_000_000).unwrap(),
            TimerWheel::Internet.geometry(1_000_000_000).unwrap(),
            TimerWheel::Custom {
                tick_ns: 4_000,
                slots: 128,
                levels: 4,
            }
            .geometry(1_000_000)
            .unwrap(),
        ]
    }

    #[test]
    fn presets_resolve_to_the_documented_geometry() {
        let int = TimerWheel::Internet.geometry(1_000_000).unwrap();
        assert_eq!((int.tick, int.slots, int.levels), (1, 64, 13));
        assert_eq!(int.coverage, 63 << 36);
        let dc = TimerWheel::Datacenter.geometry(1_000_000).unwrap();
        assert_eq!(dc, int);
        // A microsecond in nanoseconds rounds up to 1024.
        let ns = TimerWheel::Internet.geometry(1_000_000_000).unwrap();
        assert_eq!((ns.tick, ns.coverage), (1024, (63 << 36) * 1024));
        // 13 levels cover Linux's longest TCP_USER_TIMEOUT, INT_MAX ms; 12
        // would not.
        assert!(int.coverage >= i32::MAX as u64 * 1_000);
        let twelve = TimerWheel::Custom {
            tick_ns: 1_000,
            slots: 64,
            levels: 12,
        }
        .geometry(1_000_000)
        .unwrap();
        assert!(twelve.coverage < i32::MAX as u64 * 1_000);
        // A 40 ms delayed ACK, a 200 ms RTO.
        assert_eq!(int.lateness_bound(40_000), 4_096);
        assert_eq!(int.lateness_bound(200_000), 4_096);
        for (tick_ns, slots, levels) in [
            (0, 64, 4),
            (1000, 32, 4),
            (1000, 96, 4),
            (1000, 64, 0),
            (1000, 64, 17),
            (1000, 8192, 4),
        ] {
            assert!(
                TimerWheel::Custom {
                    tick_ns,
                    slots,
                    levels
                }
                .geometry(1_000_000)
                .is_err()
            );
        }
    }

    // A timer at the boundary of each level is filed in it, at most one of
    // its granules late and never early.
    #[test]
    fn each_level_keeps_its_bound() {
        for g in geometries() {
            let mut wheel = Wheel::new(g).unwrap();
            let mut links = Links(vec![TimerLink::UNLINKED; 1]);
            let now = 12_345 * g.tick;
            wheel.forward(now);
            for level in 0..u32::from(g.levels) {
                let start = if level == 0 {
                    1
                } else {
                    u64::from(g.slots - 1) << (3 * (level - 1))
                };
                let end = (u64::from(g.slots - 1) << (3 * level)) - 1;
                for delay in [start, start + 1, (start + end) / 2, end] {
                    for offset in [0, 1, g.tick - 1] {
                        let deadline = now + delay * g.tick - offset.min(delay * g.tick - 1);
                        wheel.arm(&mut links, 0, deadline);
                        let filed = wheel.filed(&links.0[0]).unwrap();
                        let bound = g.lateness_bound(deadline - now);
                        assert!(filed >= deadline, "{g:?} {level} {delay}");
                        assert!(filed - deadline < bound, "{g:?} {level} {delay} {filed}");
                        assert!(bound <= sat_shl(g.tick, 3 * level));
                        wheel.cancel(&mut links, 0);
                    }
                }
            }
        }
    }

    // Randomized arms (earlier, later, unchanged), cancels and runs, on
    // time or late, against an oracle of exact deadlines: every timer runs
    // once, never before its deadline, and its bucket expires within its
    // level's bound of the deadline it was filed for; a run files a timer
    // again at most once; nothing is lost.
    #[test]
    fn randomized_against_an_oracle() {
        for g in geometries() {
            for seed in 1..=24u64 {
                let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                let ids = 64 + 64 * (seed % 3) as usize;
                let mut wheel = Wheel::new(g).unwrap();
                let mut links = Links(vec![TimerLink::UNLINKED; ids]);
                // id -> (exact deadline, deadline it was filed for, time filed)
                let mut armed: BTreeMap<u32, (u64, u64, u64)> = BTreeMap::new();
                let mut now = rng.below(1 << 40);
                wheel.forward(now);
                let span =
                    [g.tick * 60, g.tick * 3000, g.tick << 20, g.coverage / 4][seed as usize % 4];
                let mut fired = 0u64;
                for _ in 0..3000 {
                    for _ in 0..rng.below(4) {
                        let id = rng.below(ids as u64) as u32;
                        match rng.below(8) {
                            0 => {
                                wheel.cancel(&mut links, id);
                                armed.remove(&id);
                            }
                            roll => {
                                let deadline = match (roll, armed.get(&id)) {
                                    (1, Some(&(exact, ..))) => exact,
                                    (2, Some(&(exact, ..))) => exact + rng.below(span),
                                    _ => now + 1 + rng.below(span),
                                };
                                let before = wheel.filed(&links.0[id as usize]);
                                wheel.arm(&mut links, id, deadline);
                                let after = wheel.filed(&links.0[id as usize]).unwrap();
                                // Kept where it is: still the deadline and
                                // the time it was filed for.
                                let kept = before.is_some_and(|b| b <= deadline);
                                let (filed, since) = match before {
                                    Some(b) if b <= deadline => {
                                        assert_eq!(after, b);
                                        let a = armed[&id];
                                        (a.1, a.2)
                                    }
                                    _ => {
                                        // Beyond reach it waits in the last
                                        // bucket, a lower bound.
                                        if deadline.saturating_sub(wheel.clock()) + g.tick
                                            <= g.coverage
                                        {
                                            assert!(after >= deadline);
                                        }
                                        (deadline, wheel.clock())
                                    }
                                };
                                assert!(!kept || after <= deadline);
                                armed.insert(id, (deadline, filed, since));
                            }
                        }
                    }
                    wheel.check(&mut links, armed.keys().copied());
                    // On time at the wheel's next expiry, or late. The
                    // wake is never after any timer's bucket.
                    let wake = wheel.next_expiry();
                    let earliest = armed
                        .keys()
                        .map(|&id| wheel.filed(&links.0[id as usize]).unwrap())
                        .min();
                    assert_eq!(wake.is_some(), earliest.is_some());
                    if let (Some(wake), Some(earliest)) = (wake, earliest) {
                        assert!(wake <= earliest);
                    }
                    let target = match (wake, rng.below(10)) {
                        (Some(w), 0..=6) => w.max(now),
                        (_, 7) => now + rng.below(span * 4),
                        _ => now + rng.below(g.tick * 8),
                    };
                    now = target;
                    let mut refiled = Vec::new();
                    while let Some((id, expiry)) = wheel.due(now) {
                        let (exact, filed, since) = armed[&id];
                        if exact > now {
                            // Filed again in reach, it runs after `now`, so
                            // once per run. Only a drive later than the
                            // wheel's reach brings a lower bound back.
                            assert!(!refiled.contains(&id), "filed twice in one run");
                            let clock = wheel.clock();
                            wheel.cancel(&mut links, id);
                            wheel.arm(&mut links, id, exact);
                            if wheel.filed(&links.0[id as usize]).unwrap() > now {
                                refiled.push(id);
                            } else {
                                assert!(exact - clock + g.tick > g.coverage);
                            }
                            armed.insert(id, (exact, exact, clock));
                            continue;
                        }
                        // Never early, and within the bound of its level
                        // (in reach: its tick within coverage of the clock;
                        // a deadline already due went to the due list, one
                        // beyond reach to the last bucket, a lower bound).
                        assert!(now >= exact);
                        if filed > since && filed - since + g.tick <= g.coverage {
                            assert!(expiry >= filed, "{g:?} early bucket");
                            assert!(
                                expiry - filed < g.lateness_bound(filed - since),
                                "{g:?} seed {seed}: {expiry} {filed} {since}"
                            );
                        }
                        wheel.cancel(&mut links, id);
                        armed.remove(&id);
                        fired += 1;
                    }
                    wheel.finish(now);
                }
                // Nothing is lost: running far enough ends every timer.
                while !armed.is_empty() {
                    now = wheel.next_expiry().unwrap().max(now);
                    while let Some((id, _)) = wheel.due(now) {
                        let exact = armed[&id].0;
                        wheel.cancel(&mut links, id);
                        if exact > now {
                            wheel.arm(&mut links, id, exact);
                        } else {
                            armed.remove(&id);
                        }
                    }
                    wheel.finish(now);
                }
                assert_eq!(wheel.next_expiry(), None);
                assert!(fired > 0);
            }
        }
    }

    // A deadline past the last level waits in its farthest bucket and is
    // filed again from there until it is in reach: never early.
    #[test]
    fn beyond_coverage_is_filed_again_never_early() {
        let g = TimerWheel::Custom {
            tick_ns: 1_000,
            slots: 64,
            levels: 2,
        }
        .geometry(1_000_000)
        .unwrap();
        let mut wheel = Wheel::new(g).unwrap();
        let mut links = Links(vec![TimerLink::UNLINKED; 1]);
        let deadline = g.coverage * 5 + 3;
        wheel.arm(&mut links, 0, deadline);
        let mut runs = 0;
        let now = loop {
            let now = wheel.next_expiry().unwrap();
            let (id, _) = wheel.due(now).unwrap();
            wheel.cancel(&mut links, id);
            runs += 1;
            if deadline <= now {
                break now;
            }
            wheel.arm(&mut links, id, deadline);
            assert!(wheel.due(now).is_none());
            wheel.finish(now);
        };
        assert!(now >= deadline && now - deadline < g.lateness_bound(g.coverage));
        // Five refilings at most a last-level span apart reach 5x coverage.
        assert!(runs >= 5);
    }

    // The end of the clock saturates: a deadline at u64::MAX runs at it.
    #[test]
    fn end_of_clock_deadlines_saturate() {
        for g in geometries() {
            let mut wheel = Wheel::new(g).unwrap();
            let mut links = Links(vec![TimerLink::UNLINKED; 2]);
            let now = u64::MAX - 1000;
            wheel.forward(now);
            wheel.arm(&mut links, 0, u64::MAX);
            wheel.arm(&mut links, 1, now + 500);
            assert!(wheel.next_expiry().is_some());
            let mut ran = 0;
            while let Some((id, _)) = wheel.due(u64::MAX) {
                wheel.cancel(&mut links, id);
                ran += 1;
            }
            assert_eq!(ran, 2);
        }
    }

    #[test]
    fn socket_wheel_matches_oracle_across_geometries_lazy_rearm_and_u64_max() {
        for g in geometries() {
            let cap = 64usize;
            let mut wheel = SocketWheel::new(cap, g).unwrap();
            let mut oracle: Vec<Option<u64>> = vec![None; cap];
            let mut rng = 0x517c_c1b7_2722_0a95u64;
            let mut next_u64 = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            let mut now = 1_000u64;
            wheel.forward(now);
            for step in 0..4_000 {
                let op = next_u64() % 10;
                if op < 6 {
                    let slot = (next_u64() as usize) % cap;
                    let deadline = match next_u64() % 8 {
                        0 => None,
                        1 => Some(u64::MAX),
                        2 => Some(now),
                        3 => Some(now.saturating_add(1 + (next_u64() % 32))),
                        4 => Some(now.saturating_add(1 + (next_u64() % 500_000))),
                        5 => Some(now.saturating_add(1 + (next_u64() % 100_000_000))),
                        6 => Some(now.saturating_add(g.coverage.min(u64::MAX / 2))),
                        _ => Some(now.saturating_sub(next_u64() % 100)),
                    };
                    wheel.set(slot, deadline);
                    oracle[slot] = deadline;
                } else if op == 6 {
                    let slot = (next_u64() as usize) % cap;
                    wheel.reclaim(slot);
                    oracle[slot] = None;
                } else {
                    now = now.saturating_add(1 + (next_u64() % 10_000));
                    while let Some((d, slot)) = wheel.due_by(now) {
                        let expected = oracle
                            .iter()
                            .enumerate()
                            .filter_map(|(i, &o)| o.filter(|&t| t <= now).map(|t| (t, i)))
                            .min();
                        assert_eq!(Some((d, slot)), expected, "step={step} now={now}");
                        let rearm = if next_u64() % 2 == 0 {
                            None
                        } else {
                            Some(now.saturating_add(1 + (next_u64() % 100_000)))
                        };
                        wheel.set(slot, rearm);
                        oracle[slot] = rearm;
                    }
                    let expected_none = oracle
                        .iter()
                        .filter_map(|&o| o)
                        .find(|&t| t <= now);
                    assert_eq!(expected_none, None, "missed due timer at step={step} now={now}");
                    assert!(
                        wheel.earliest_possible() > now,
                        "earliest_possible={} <= now={} after drain",
                        wheel.earliest_possible(),
                        now
                    );
                }
                let expected_first = oracle
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &o)| o.map(|t| (t, i)))
                    .min();
                let expected_armed = oracle.iter().filter(|o| o.is_some()).count() as u32;
                assert_eq!(wheel.armed_count, expected_armed, "armed_count mismatch at step={step}");
                assert_eq!(wheel.first(), expected_first, "first() mismatch at step={step}");
                assert!(
                    wheel.earliest_possible() <= expected_first.map_or(u64::MAX, |(d, _)| d),
                    "earliest_possible violated at step={step}"
                );
            }
            // Final u64::MAX drain.
            wheel.set(3, Some(u64::MAX));
            oracle[3] = Some(u64::MAX);
            assert_eq!(
                wheel.first(),
                oracle
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &o)| o.map(|t| (t, i)))
                    .min()
            );
            while let Some((d, slot)) = wheel.due_by(u64::MAX) {
                assert_eq!(oracle[slot], Some(d));
                wheel.reclaim(slot);
                oracle[slot] = None;
            }
            assert_eq!(wheel.first(), None);
            assert_eq!(wheel.armed_count, 0);
            assert_eq!(wheel.level_mask, 0);
            assert_eq!(wheel.earliest_possible(), u64::MAX);
        }
    }

    #[test]
    fn socket_wheel_same_deadline_rearm_at_minimum_capacity() {
        let geometry = TimerWheel::Internet.geometry(1_000_000).unwrap();
        let mut wheel = SocketWheel::new(1, geometry).unwrap();
        let deadline = 1_001;
        wheel.set(0, Some(deadline));
        for _ in 0..4 {
            wheel.set(0, Some(deadline));
            assert_eq!(wheel.first(), Some((deadline, 0)));
            assert_eq!(wheel.armed_count, 1);
        }

        assert_eq!(wheel.due_by(deadline - 1), None);
        assert_eq!(wheel.due_by(deadline), Some((deadline, 0)));
        // due_by peeks. Clear the handled timer as the owner would.
        wheel.set(0, None);
        assert_eq!(wheel.due_by(deadline), None);
        assert_eq!(wheel.first(), None);
        assert_eq!(wheel.armed_count, 0);
    }

    #[test]
    fn socket_wheel_first_cache_stays_valid_on_single_flow_postpones_and_non_winner_updates() {
        let g = TimerWheel::Internet.geometry(1_000_000).unwrap();
        let mut wheel = SocketWheel::new(16, g).unwrap();
        assert!(wheel.first_valid.get());
        assert_eq!(wheel.first(), None);

        // Single-flow Bulk TX pattern: repeated postpones keep cache valid in O(1).
        for step in 1..=256u64 {
            wheel.set(0, Some(step * 1_000));
            assert!(wheel.first_valid.get(), "1-flow postpone invalidated cache at step={step}");
            assert_eq!(wheel.first(), Some((step * 1_000, 0)));
            assert_eq!(wheel.earliest_possible(), step * 1_000);
        }

        // Multi-flow: non-winner updates and cancellations never invalidate cache.
        wheel.set(1, Some(500_000));
        assert!(wheel.first_valid.get());
        assert_eq!(wheel.first(), Some((256_000, 0)));
        wheel.set(2, Some(256_000)); // Tie at same deadline with higher slot -> slot 0 stays winner.
        assert!(wheel.first_valid.get());
        assert_eq!(wheel.first(), Some((256_000, 0)));
        wheel.set(1, Some(100_000)); // Earlier non-winner takes over in O(1).
        assert!(wheel.first_valid.get());
        assert_eq!(wheel.first(), Some((100_000, 1)));
        wheel.set(2, None); // Cancel non-winner -> cache stays valid.
        assert!(wheel.first_valid.get());
        assert_eq!(wheel.first(), Some((100_000, 1)));

        // Postponing current winner with armed_count > 1 invalidates lazily and recomputes cleanly.
        wheel.set(1, Some(300_000));
        assert!(!wheel.first_valid.get());
        assert_eq!(wheel.first(), Some((256_000, 0)));
        assert!(wheel.first_valid.get());

        // Cancelling down to 0 restores valid empty cache.
        wheel.reclaim(0);
        assert!(!wheel.first_valid.get());
        assert_eq!(wheel.first(), Some((300_000, 1)));
        wheel.set(1, None);
        assert!(wheel.first_valid.get());
        assert_eq!(wheel.first(), None);
        assert_eq!(wheel.armed_count, 0);
    }

    #[test]
    fn socket_wheel_never_fires_early_across_all_13_levels_and_boundaries() {
        for units_per_second in [1_000_000u64, 1_000_000_000u64] {
            let g = TimerWheel::Internet.geometry(units_per_second).unwrap();
            assert_eq!(g.levels, 13);
            assert_eq!(g.slots, 64);
            let tick = g.tick;

            let mut wheel = SocketWheel::new(16, g).unwrap();
            let base = 10_000 * tick;
            wheel.forward(base);

            // Verify every single one of the 13 levels (granules tick * 8^level)
            // using a non-bucket-aligned offset so `bucket_start <= d - 1 < d`:
            // `first()` must return exact `d` (never bucket floor), `due_by(d - 1)`
            // must return `None` (never fires even 1 unit early), and `due_by(d)`
            // must return `Some((d, slot))` at the exact tick.
            for level in 0..u32::from(g.levels) {
                let granule = tick << (LEVEL_SHIFT * level);
                let delta_ticks = if level == 0 {
                    37u64
                } else {
                    // Place strictly inside level `level` with a non-zero sub-granule
                    // remainder so the bucket floor precedes `d` by `granule - 1`.
                    (63u64 << (LEVEL_SHIFT * (level - 1))) + (3u64 << (LEVEL_SHIFT * level))
                };
                let d = base
                    .saturating_add(delta_ticks.saturating_mul(tick))
                    .saturating_add(granule - 1);
                let slot = level as usize;
                wheel.set(slot, Some(d));
                assert_eq!(
                    wheel.first(),
                    Some((d, slot)),
                    "level={level} units={units_per_second}"
                );
                assert_eq!(
                    wheel.due_by(d - 1),
                    None,
                    "fired early at d-1 for level={level} units={units_per_second}"
                );
                assert_eq!(
                    wheel.due_by(d),
                    Some((d, slot)),
                    "missed exact deadline d for level={level} units={units_per_second}"
                );
                wheel.reclaim(slot);
                assert_eq!(wheel.first(), None);
                // Reset wheel clock for the next level check.
                wheel = SocketWheel::new(16, g).unwrap();
                wheel.forward(base);
            }

            // Boundary check at u64::MAX - 1 vs u64::MAX.
            wheel.set(0, Some(u64::MAX));
            assert_eq!(wheel.first(), Some((u64::MAX, 0)));
            assert_eq!(wheel.due_by(u64::MAX - 1), None);
            assert_eq!(wheel.due_by(u64::MAX), Some((u64::MAX, 0)));
            wheel.reclaim(0);
            assert_eq!(wheel.first(), None);
        }
    }
}
